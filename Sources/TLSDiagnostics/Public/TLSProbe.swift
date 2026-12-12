import Foundation
import SSLPinning

public enum TLSProbe {
    public struct Result: Sendable {
        public let chain: [CertificateInfo]
        public let trustStatus: SystemTrustStatus?
        public let pinningError: SSLPinningError?
    }
    
    public enum Error: LocalizedError {
        case unsupportedScheme
        case noCertificates(host: String)
        case handshakeFailed(underlyingError: Swift.Error)
        
        public var errorDescription: String? {
            switch self {
            case .unsupportedScheme:
                "Certificate preview is only available for https and rtsps URLs."
            case .noCertificates(let host):
                "No server certificate chain was captured for \(host)."
            case .handshakeFailed(underlyingError: let error):
                "TLS handshake failed: \(error.localizedDescription)"
            }
        }
    }

    private static func probeURL(for url: URL) throws -> URL {
        guard let scheme = url.scheme?.lowercased() else {
            throw Error.unsupportedScheme
        }

        switch scheme {
        case "https":
            return url
        case "rtsps":
            guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
                throw Error.unsupportedScheme
            }
            if components.port == nil {
                components.port = 322
            }
            components.scheme = "https"
            guard let probeURL = components.url else {
                throw Error.unsupportedScheme
            }
            return probeURL
        default:
            throw Error.unsupportedScheme
        }
    }
    
    public static func inspect(
        for url: URL,
        policy: ServerTrustPolicy,
        redirectPolicy: RedirectPolicy = .follow
    ) async throws -> Result {

        let probeURL = try probeURL(for: url)
        let (session, delegate) = ProbeNetworkSession.makeSession(policy: policy)

        defer {
            session.finishTasksAndInvalidate()
        }

        let requestError: Swift.Error?
        do {
            _ = try await session.data(from: probeURL)
            requestError = nil
        } catch {
            try? await Task.sleep(nanoseconds: 100_000_000) // 100ms
            
            if delegate.evaluator.certificateChainsByHost.keys.isEmpty {
                do {
                    _ = try await session.data(from: probeURL)
                    requestError = nil
                } catch {
                    requestError = error
                }
            } else {
                requestError = nil
            }
        }
        
        let host = url.host ?? ""
        let hostKey = host.lowercased()
        
        let chain = delegate.evaluator.certificateChainsByHost[host]
            ?? delegate.evaluator.certificateChainsByHost.first { $0.key.lowercased() == hostKey }?.value
        
        guard let chain, !chain.isEmpty else {
            if let requestError {
                throw Error.handshakeFailed(
                    underlyingError: requestError
                )
            }
            throw Error.noCertificates(host: host)
        }

        return Result(
            chain: chain,
            trustStatus: delegate.evaluator.trustStatusByHost[host],
            pinningError: delegate.lastPinningError
        )
    }
}
