//
//  ConnectionStrategy.swift
//  TunnelKit
//
//  Created by Davide De Rosa on 6/18/18.
//  Copyright (c) 2022 Davide De Rosa. All rights reserved.
//
//  https://github.com/passepartoutvpn
//
//  This file is part of TunnelKit.
//
//  TunnelKit is free software: you can redistribute it and/or modify
//  it under the terms of the GNU General Public License as published by
//  the Free Software Foundation, either version 3 of the License, or
//  (at your option) any later version.
//
//  TunnelKit is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//  GNU General Public License for more details.
//
//  You should have received a copy of the GNU General Public License
//  along with TunnelKit.  If not, see <http://www.gnu.org/licenses/>.
//
//  This file incorporates work covered by the following copyright and
//  permission notice:
//
//      Copyright (c) 2018-Present Private Internet Access
//
//      Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
//      The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
//      THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
//

import Foundation
import NetworkExtension
import SwiftyBeaver
import TunnelKitCore
import TunnelKitAppExtension
import TunnelKitOpenVPNCore
import TunnelKitOpenVPNManager

private let log = SwiftyBeaver.self

class ConnectionStrategy {
    private var remotes: [ResolvedRemote]

    private var currentRemoteIndex: Int
    
    var currentRemote: ResolvedRemote? {
        guard currentRemoteIndex < remotes.count else {
            return nil
        }
        return remotes[currentRemoteIndex]
    }

    init(configuration: OpenVPN.Configuration) {
        guard var remotes = configuration.remotes, !remotes.isEmpty else {
            fatalError("No remotes provided")
        }
        if configuration.randomizeEndpoint ?? false {
            remotes.shuffle()
        }
        self.remotes = remotes.map(ResolvedRemote.init)
        currentRemoteIndex = 0
    }

    func hasEndpoints() -> Bool {
        guard let remote = currentRemote else {
            return false
        }
        return !remote.isResolved || remote.currentEndpoint != nil
    }

    @discardableResult
    func tryNextEndpoint() -> Bool {
        guard let remote = currentRemote else {
            return false
        }
        log.debug("Try next endpoint in current remote: \(remote.maskedDescription)")
        if remote.nextEndpoint() {
            return true
        }

        log.debug("Exhausted endpoints, try next remote")
        currentRemoteIndex += 1
        if currentRemoteIndex >= remotes.count {
            currentRemoteIndex = 0
        }
        guard let _ = currentRemote else {
            log.debug("Exhausted remotes, giving up")
            return false
        }
        return true
    }
    
    func createSocket(
        from provider: NEProvider,
        timeout: Int,
        queue: DispatchQueue,
        completionHandler: @escaping (Result<GenericSocket, OpenVPNProviderError>) -> Void)
    {
        guard let remote = currentRemote else {
            completionHandler(.failure(.exhaustedEndpoints))
            return
        }
        if remote.isResolved, let endpoint = remote.currentEndpoint {
            log.debug("Pick current endpoint: \(endpoint.maskedDescription)")
            guard let socket = self.createSocket(to: endpoint) else {
                log.error("createSocket() to endpoint '\(endpoint.maskedDescription)' failed (already resolved)")
                completionHandler(.failure(.dnsFailure))
                return
            }
            completionHandler(.success(socket))
            return
        }

        log.debug("No resolved endpoints, will resort to DNS resolution")
        log.debug("DNS resolve address: \(remote.maskedDescription)")

        remote.resolve(timeout: timeout, queue: queue) {
            guard let endpoint = remote.currentEndpoint else {
                log.error("No endpoints available")
                completionHandler(.failure(.dnsFailure))
                return
            }
            log.debug("Pick current endpoint: \(endpoint.maskedDescription)")
            guard let socket = self.createSocket(to: endpoint) else {
                log.error("createSocket() to endpoint '\(endpoint.maskedDescription)' failed")
                completionHandler(.failure(.dnsFailure))
                return
            }
            completionHandler(.success(socket))
        }
    }

    func createSocket(to endpoint: Endpoint) -> GenericSocket? {
        let host: Network.NWEndpoint.Host? = {
            if let ipv4Address = IPv4Address(endpoint.address) {
                return .ipv4(ipv4Address)
            } else if let ipv6Address = IPv6Address(endpoint.address) {
                return .ipv6(ipv6Address)
            }
            return nil
        }()
        guard let host = host else { return nil }
        let port = Network.NWEndpoint.Port(integerLiteral: endpoint.proto.port)
        let (parameters, transportProtocol): (Network.NWParameters, ConnectionSocket.TransportProtocol) = {
            switch (endpoint.proto.socketType) {
                case .udp, .udp4, .udp6:
                    return (.udp, .udp)
                case .tcp, .tcp4, .tcp6:
                    return (.tcp, .tcp)
            }
        }()
        return ConnectionSocket(impl: NWConnection(host: host, port: port, using: parameters), transportProtocol: transportProtocol)
    }
}

public class ConnectionSocket: GenericSocket {
    public enum TransportProtocol {
        case udp
        case tcp
    }
    public var remoteAddress: String? {
        switch impl.endpoint {
            case .hostPort(host: let host, port: let port):
                switch host {
                    case .ipv4(let address): return "\(address)"
                    case .ipv6(let address): return "\(address)"
                    default: return nil
                }
            @unknown default:
                return nil
        }
    }

    public private(set) var isShutdown: Bool = false
    public private(set) var isActive: Bool = false
    private var shouldReconnect = false

    public weak var delegate: GenericSocketDelegate?
    private weak var queue: DispatchQueue?

    private let impl: NWConnection
    public let transportProtocol: TransportProtocol

    public init(impl: NWConnection, transportProtocol: TransportProtocol) {
        self.impl = impl
        self.transportProtocol = transportProtocol
    }

    public func start(queue: DispatchQueue, activeTimeout: Int) {
        self.queue = queue
        queue.schedule(after: .milliseconds(activeTimeout)) { [weak self] in
            guard let _self = self else {
                return
            }
            if !_self.isActive && !_self.isShutdown {
                _self.delegate?.socketDidTimeout(_self)
            }
        }
        impl.stateUpdateHandler = { state in
            switch state {
                case .ready:
                    self.isActive = true
                    self.delegate?.socketDidBecomeActive(self)
                case .failed(let error):
                    self.delegate?.socket(self, didShutdownWithFailure: true, shouldReconnect: false)
                case .cancelled:
                    self.delegate?.socket(self, didShutdownWithFailure: false, shouldReconnect: self.shouldReconnect)
                @unknown default:
                    return
            }
        }
        impl.betterPathUpdateHandler = { [weak self] newHasBetterPath in
            if newHasBetterPath {
                if let self = self {
                    self.delegate?.socketHasBetterPath(self)
                }
            }
        }
        impl.start(queue: queue)
    }

    public func shutdown(shouldReconnect: Bool) {
        impl.cancel()
        self.shouldReconnect = shouldReconnect
        isShutdown = true
    }
}

extension ConnectionSocket: LinkProducer {
    public func link(xorMask: UInt8?) -> LinkInterface {
        switch self.transportProtocol {
            case .tcp:
                return NETCPLink(impl: impl, maxPacketSize: nil, xorMask: xorMask)
            case .udp:
                return NEUDPLink(impl: impl, maxDatagrams: nil, xorMask: xorMask)
        }
    }
}
