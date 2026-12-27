//
//  OpenVPNAdapter.swift
//  TunnelKit
//
//  Created by Roopesh Chander on 11/16/22.
//  Copyright (c) 2022 Roopesh Chander. All rights reserved.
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
/*
#if os(iOS)
import SystemConfiguration.CaptiveNetwork
#else
import CoreWLAN
#endif
 */

import TunnelKitCore
import TunnelKitOpenVPNCore
import TunnelKitManager
import TunnelKitOpenVPNManager
import TunnelKitOpenVPNProtocol
import TunnelKitAppExtension
import CTunnelKitCore
import __TunnelKitUtils

private let log = SwiftyBeaver.self

public protocol OpenVPNAdapterDelegate: AnyObject {
    func sessionWillStart()
    func sessionDidStart(serverConfiguration: OpenVPN.Configuration)
    func sessionDidStop(error: Error?)
}

private enum RestartMode {
    case noRestart
    case restartImmediately
    case restartWhenPathAvailable
    case restartAfterDelay
}

private enum State: CustomStringConvertible {
    case startingSocket(completionHandler: (Error?) -> Void)
    case startingSession(socket: GenericSocket, completionHandler: (Error?) -> Void)
    case started(socket: GenericSocket)
    case stopping(completionHandler: (() -> Void)?, restartMode: RestartMode)
    case stopped(restartMode: RestartMode)

    var description: String {
        switch self {
            case .startingSocket: return "starting socket"
            case .startingSession: return "starting session"
            case .started: return "started"
            case .stopping(_, restartMode: let restartMode):
                switch restartMode {
                    case .noRestart: return "stopping (no restart)"
                    case .restartImmediately: return "stopping (restart immediately)"
                    case .restartWhenPathAvailable: return "stopping (restart when path available)"
                    case .restartAfterDelay: return "stopping (restart after delay)"
                }
            case .stopped(let restartMode):
                switch restartMode {
                    case .noRestart: return "stopped (no restart)"
                    case .restartImmediately: return "stopped (restart immediately)"
                    case .restartWhenPathAvailable: return "stopped (restart when path available)"
                    case .restartAfterDelay: return "stopped (restart after delay)"
                }
        }
    }
}

public enum OpenVPNAdapterError: Error {
    case noNetworkConnectivity
    case socketError
}

public class OpenVPNAdapter {

    /// Packet tunnel provider.
    private weak var packetTunnelProvider: NEPacketTunnelProvider?

    // Delegate
    public weak var delegate: OpenVPNAdapterDelegate?

    /// An optional string describing host app version on tunnel start.
    public var appVersion: String?

    /// The log level when `OpenVPNTunnelProvider.Configuration.shouldDebug` is enabled.
    public var debugLogLevel: SwiftyBeaver.Level = .debug

    /// The number of milliseconds after which a DNS resolution fails.
    public var dnsTimeout = 3000

    /// The number of milliseconds after which the tunnel gives up on a connection attempt.
    public var socketTimeout = 5000

    /// The number of milliseconds after which the tunnel is shut down forcibly.
    public var shutdownTimeout = 2000

    /// The number of milliseconds after which a reconnection attempt is issued.
    public var reconnectionDelay = 1000
    /// The maximum number of milliseconds between two reconnection attempts.
    public var maxReconnectionDelay = 30000

    /// The number of milliseconds between data count updates. Set to 0 to disable updates (default).
    public var dataCountInterval = 0

    /// A list of public DNS servers to use as fallback when none are provided (defaults to CloudFlare).
    public var fallbackDNSServers = [
        "1.1.1.1",
        "1.0.0.1",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001"
    ]

    /// A handler to call if AUTH_FAIL occurs even after retrying without local TLS options.
    /// If this is set, it's called and the tunnel is not cancelled.
    /// If this is not set, the tunnel is cancelled.
    public var authFailShutdownHandler: (() -> Void)?


    /// A handler to call when the adapter needs to flush the log to disk.
    /// We're forced do this ugly thing because in SwiftyBeaver
    /// BaseDestination.flush() is not open, and not overrideable.
    public var flushLogHandler: (() -> Void)?

    // MARK: Constants

    public let tunnelQueue = DispatchQueue(label: OpenVPNTunnelProvider.description(), qos: .utility)

    private let prngSeedLength = 64

    private var cachesURL: URL {
        let appGroup = cfg.appGroup
        guard let containerURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) else {
            fatalError("No access to app group: \(appGroup)")
        }
        return containerURL.appendingPathComponent("Library/Caches/")
    }

    // MARK: Tunnel configuration

    private var cfg: OpenVPN.ProviderConfiguration!

    private var strategy: ConnectionStrategy!

    // MARK: Internal state

    private var session: OpenVPNSession?

    private var socket: GenericSocket?

    private var shouldReconnect = false
    /// The number of consecutive failed reconnection attempts.
    private var reconnectionAttempt = 0

    /// Identifies the current connection attempt, so that timers and
    /// callbacks that belong to an earlier attempt can be told apart.
    private var connectionAttemptID = 0

    private var reasserting: Bool  = false {
        didSet {
            log.info("Reasserting flag \(reasserting ? "set" : "cleared")")
            self.packetTunnelProvider?.reasserting = reasserting
        }
    }

    private var state: State = .stopped(restartMode: .noRestart) {
        didSet {
            log.info("State changed to: \(state)")
        }
    }

    // MARK: NWPathMonitor usage

    private var pathMonitor: NWPathMonitor?

    private var isSatifiablePathFoundAfterStartingTunnel = false

    public init(with packetTunnelProvider: NEPacketTunnelProvider) {
        self.packetTunnelProvider = packetTunnelProvider
    }

    deinit {
        (pathMonitor as? NWPathMonitor)?.cancel()
    }

    /// Start the tunnel
    ///
    /// Initializes the session and starts the tunnel

    public func start(providerConfiguration: OpenVPN.ProviderConfiguration,
                      credentials: OpenVPN.Credentials?,
                      completionHandler: @escaping (Error?) -> Void) {

        cfg = providerConfiguration

        guard OpenVPN.prepareRandomNumberGenerator(seedLength: prngSeedLength) else {
            completionHandler(OpenVPNProviderConfigurationError.prngInitialization)
            return
        }

        if let appVersion = appVersion {
            log.info("App version: \(appVersion)")
        }
        cfg.print()

        // prepare to pick endpoints
        strategy = ConnectionStrategy(configuration: cfg.configuration)

        let session: OpenVPNSession
        do {
            session = try OpenVPNSession(queue: tunnelQueue, configuration: cfg.configuration, cachesURL: cachesURL)
        } catch let e {
            completionHandler(e)
            return
        }
        session.credentials = credentials
        session.delegate = self
        self.session = session

        logCurrentSSID()

        self.state = .startingSocket(completionHandler: completionHandler)

        log.info("Setting up path monitor")
        let pathMonitor = NWPathMonitor()
        pathMonitor.pathUpdateHandler = { [weak self] path in
            self?.handlePathUpdate(path: path)
        }
        pathMonitor.start(queue: self.tunnelQueue)
        self.pathMonitor = pathMonitor

        self.tunnelQueue.asyncAfter(deadline: .now() + .seconds(3)) {
            if !self.isSatifiablePathFoundAfterStartingTunnel {
                self.state = .stopped(restartMode: .noRestart)
                completionHandler(OpenVPNAdapterError.noNetworkConnectivity)
            }
        }
    }

    private func handlePathUpdate(path: Network.NWPath) {
        log.info("handlePathUpdate: Network change detected with \(path.status) route and interface order \(path.availableInterfaces)")
        log.info("handlePathUpdate: state = \(state)")
        guard let session = self.session else {
            log.error("\(#function): session is nil")
            return
        }
        switch self.state {
            case .startingSocket:
                // Only the initial connection is waiting for a path here.
                // Reconnections create their socket right away, and path
                // updates must not restart an attempt that is in progress.
                if path.status == .satisfied && !self.isSatifiablePathFoundAfterStartingTunnel {
                    self.isSatifiablePathFoundAfterStartingTunnel = true
                    self.connectTunnel(session: session)
                }
            case .started(let socket):
                if path.status != .satisfied {
                    log.info("handlePathUpdate: Connectivity not available, pausing backend.")
                    session.sendExitNotificationIfApplicable(completion: nil)
                    session.pause()
                    self.state = .stopping(completionHandler: nil, restartMode: .restartWhenPathAvailable)
                    socket.shutdown(shouldReconnect: false)
                }
            case .stopping:
                break
            case .stopped(let restartMode):
                if restartMode == .restartWhenPathAvailable && path.status == .satisfied {
                    log.info("handlePathUpdate: Connectivity is available, resuming backend.")
                    session.unpause()
                    self.reconnectionAttempt = 0
                    self.startReconnecting(session: session)
                } else if restartMode == .restartAfterDelay && path.status != .satisfied {
                    log.info("handlePathUpdate: Connectivity not available, will reconnect when a network path is available.")
                    self.state = .stopped(restartMode: .restartWhenPathAvailable)
                }
            default:
                break
        }
    }

    /// Stops the tunnel
    ///
    /// Sends exit notification, then shuts down the session and clears cached certificates

    public func stop(completionHandler: @escaping () -> Void) {
        guard let session = self.session else {
            log.error("\(#function): session is nil")
            return
        }
        self.tunnelQueue.async {
            switch self.state {
                case .started:
                    self.state = .stopping(completionHandler: completionHandler, restartMode: .noRestart)
                    session.shutdown(error: nil)
                default:
                    // Make sure that no connection attempt, scheduled or
                    // in progress, brings the tunnel back up after this
                    self.connectionAttemptID += 1
                    self.discardSocket()
                    self.state = .stopped(restartMode: .noRestart)
                    self.flushLog()
                    completionHandler()
            }
        }
    }
}

// MARK: Querying

extension OpenVPNAdapter {
    public func dataCount() -> DataCount? {
        return session?.dataCount()
    }

    public func serverConfiguration() -> OpenVPN.Configuration? {
        return session?.serverConfiguration() as? OpenVPN.Configuration
    }
}

private extension OpenVPNAdapter {
    // MARK: Connection (tunnel queue)

    private func connectTunnel(session: OpenVPNSession) {
        log.info("Creating link session")

        guard let packetTunnelProvider = self.packetTunnelProvider else {
            log.info("Missing packet tunnel provider")
            return
        }

        let attemptID = self.connectionAttemptID
        session.writeCertificatesToDisk()
        strategy.createSocket(from: packetTunnelProvider, timeout: dnsTimeout, queue: tunnelQueue) { result in
            self.tunnelQueue.async {
                // The attempt could have been failed or superseded while
                // the endpoint was being resolved
                guard attemptID == self.connectionAttemptID, case .startingSocket = self.state else {
                    log.info("Connection attempt is not applicable anymore (state=\(self.state))")
                    if case .success(let socket) = result {
                        socket.shutdown(shouldReconnect: false)
                    }
                    return
                }
                switch result {
                case .success(let socket):
                    self.discardSocket()
                    self.socket = socket
                    self.socket?.delegate = self
                    socket.start(queue: self.tunnelQueue, activeTimeout: self.socketTimeout)

                case .failure(let error):
                    log.error("Unable to create socket: \(error)")
                    self.strategy.tryNextEndpoint()
                    self.tunnelQueue.schedule(after: .milliseconds(self.reconnectionDelay)) {
                        guard attemptID == self.connectionAttemptID, case .startingSocket = self.state else {
                            return
                        }
                        self.connectTunnel(session: session)
                    }
                }
            }
        }
    }
}

@available(macOS 10.14, iOS 12.0, *)
extension Network.NWPath {
        var isValid: Bool {
        guard status == .satisfied else { return false }
        guard let primaryInterface = availableInterfaces.first else { return false }
        if primaryInterface.type == .other && primaryInterface.name.hasPrefix("u") {
            return false
        }
        return true
    }
}

extension OpenVPNAdapter: GenericSocketDelegate {

    // MARK: GenericSocketDelegate (tunnel queue)

    public func socketDidTimeout(_ socket: GenericSocket) {
        log.info("socketDidTimeout (state=\(self.state))")
        guard isCurrent(socket) else {
            log.info("socketDidTimeout: Ignoring stale socket")
            return
        }
        failConnectionAttempt(with: OpenVPNAdapterError.socketError)
    }

    public func socketDidBecomeActive(_ socket: GenericSocket) {
        log.info("socketDidBecomeActive (state=\(self.state))")
        guard isCurrent(socket) else {
            log.info("socketDidBecomeActive: Shutting down stale socket")
            socket.shutdown(shouldReconnect: false)
            return
        }
        guard let session = session, let producer = socket as? LinkProducer else {
            return
        }
        if case .startingSocket(let completionHandler) = self.state {
            self.state = .startingSession(socket: socket, completionHandler: completionHandler)
            session.setLink(producer.link(xorMask: cfg.configuration.xorMask))
        }
    }

    public func socket(_ socket: GenericSocket, didShutdownWithFailure failure: Bool, shouldReconnect: Bool) {
        log.info("socketDidShutdown: failure=\(failure), shouldReconnect=\(shouldReconnect), state=\(self.state)")
        guard let session = self.session else {
            log.error("\(#function): session is nil")
            return
        }
        guard isCurrent(socket) else {
            log.info("socketDidShutdown: Ignoring stale socket")
            return
        }
        var shouldScheduleRestart = false
        var shouldDelayRestart = true
        switch self.state {
            case .startingSocket, .startingSession:
                // Releases the socket, cleans up the session and reports
                // the failure to whoever started this connection attempt
                failConnectionAttempt(with: OpenVPNAdapterError.noNetworkConnectivity)
                return
            case .started:
                discardSocket()
                session.cleanup()
                if self.pathMonitor?.currentPath.status == .satisfied {
                    shouldScheduleRestart = true
                    self.state = .stopped(restartMode: .restartAfterDelay)
                } else {
                    self.state = .stopped(restartMode: .restartWhenPathAvailable)
                }
            case .stopping(let completionHandler, let restartMode):
                discardSocket()
                session.cleanup()
                completionHandler?()
                if restartMode == .noRestart && !shouldReconnect {
                    // Should exit the tunnel process
                    flushLog()
                    self.packetTunnelProvider?.cancelTunnelWithError(failure ? OpenVPNAdapterError.socketError : nil)
                    self.state = .stopped(restartMode: .noRestart)
                } else {
                    // Should reconnect
                    if self.pathMonitor?.currentPath.status == .satisfied {
                        shouldScheduleRestart = true
                        shouldDelayRestart = (restartMode != .restartImmediately)
                        if restartMode == .restartWhenPathAvailable {
                            // The path became available again while the socket
                            // was shutting down. That path update was ignored
                            // (we were stopping), so we have to restart here.
                            session.unpause()
                            self.state = .stopped(restartMode: .restartAfterDelay)
                        } else {
                            self.state = .stopped(restartMode: restartMode)
                        }
                    } else {
                        self.state = .stopped(restartMode: .restartWhenPathAvailable)
                    }
                }
            case .stopped:
                // The current socket is released whenever we enter the
                // stopped state, so there is nothing left to do here
                discardSocket()
        }

        if shouldScheduleRestart {
            self.reconnectionAttempt = 0
            if shouldDelayRestart {
                log.info("socketDidShutdownWithFailure: Disconnection is recoverable, tunnel will reconnect in \(reconnectionDelay) milliseconds...")
                self.reasserting = true
                scheduleReconnection(session: session, afterMilliseconds: reconnectionDelay)
            } else {
                log.info("socketDidShutdownWithFailure: Restarting immediately")
                startReconnecting(session: session)
            }
        }
    }

    public func socketHasBetterPath(_ socket: GenericSocket) {
        guard let session = self.session else {
            log.error("\(#function): session is nil")
            return
        }
        guard isCurrent(socket) else {
            return
        }
        if case .started = self.state {
            if let pathMonitor = self.pathMonitor {
                log.info("Socket has better path. Path status: \(pathMonitor.currentPath.status). Interfaces: \(pathMonitor.currentPath.availableInterfaces)")
                if pathMonitor.currentPath.status == .satisfied {
                    self.state = .stopping(completionHandler: nil, restartMode: .restartImmediately)
                    logCurrentSSID()
                    session.reconnect(error: OpenVPNProviderError.networkChanged)
                }
            }
        }
    }
}

private extension OpenVPNAdapter {

    // MARK: Reconnection (tunnel queue)

    /// Whether the socket is the one used by the current connection attempt
    /// or session. Sockets of earlier attempts are detached from the adapter,
    /// but an event that was already queued can still reach us.
    func isCurrent(_ socket: GenericSocket) -> Bool {
        guard let currentSocket = self.socket else {
            return false
        }
        return (socket as AnyObject) === (currentSocket as AnyObject)
    }

    /// Detaches the current socket from the adapter and shuts it down, so
    /// that it neither stays open nor delivers events later on.
    func discardSocket() {
        guard var socket = self.socket else {
            return
        }
        self.socket = nil
        socket.delegate = nil
        if !socket.isShutdown {
            socket.shutdown(shouldReconnect: false)
        }
    }

    /// Fails the connection attempt in progress, if any.
    ///
    /// Releases the socket and resets the session before calling the
    /// completion handler of the attempt. For the initial connection that is
    /// the completion handler of `start()`; for a reconnection it schedules
    /// the next attempt.
    func failConnectionAttempt(with error: Error) {
        let completionHandler: (Error?) -> Void
        switch self.state {
            case .startingSocket(let handler):
                completionHandler = handler
            case .startingSession(_, let handler):
                completionHandler = handler
            case .started, .stopping, .stopped:
                return
        }
        discardSocket()
        session?.cleanup()
        self.state = .stopped(restartMode: .noRestart)
        completionHandler(error)
    }

    /// Starts an attempt to re-establish the session with the current endpoint.
    func startReconnecting(session: OpenVPNSession) {
        log.info("Tunnel is reconnecting (attempt \(reconnectionAttempt + 1))...")
        self.connectionAttemptID += 1
        self.reasserting = true
        self.state = .startingSocket(completionHandler: { [weak self] error in
            guard let self = self else {
                return
            }
            if let error = error {
                log.error("Error reconnecting: \(error)")
                self.retryReconnection(session: session)
            } else {
                log.info("Reconnected successfully")
                self.reconnectionAttempt = 0
                self.reasserting = false
            }
        })
        self.connectTunnel(session: session)
    }

    /// Called when a reconnection attempt failed. Moves on to the next
    /// endpoint (which could use another transport protocol) and tries
    /// again after a delay that grows with every failed attempt.
    func retryReconnection(session: OpenVPNSession) {
        self.reconnectionAttempt += 1
        strategy.tryNextEndpoint()
        guard self.pathMonitor?.currentPath.status == .satisfied else {
            log.info("No connectivity. Tunnel will reconnect when a network path is available.")
            self.state = .stopped(restartMode: .restartWhenPathAvailable)
            return
        }
        let exponent = min(self.reconnectionAttempt - 1, 16)
        let delay = min(reconnectionDelay << exponent, max(maxReconnectionDelay, reconnectionDelay))
        log.info("Reconnection attempt \(reconnectionAttempt) failed. Tunnel will try again in \(delay) milliseconds...")
        self.state = .stopped(restartMode: .restartAfterDelay)
        scheduleReconnection(session: session, afterMilliseconds: delay)
    }

    /// Schedules a reconnection attempt. The attempt is dropped if the
    /// adapter is not waiting for exactly this attempt once the delay is over.
    func scheduleReconnection(session: OpenVPNSession, afterMilliseconds delay: Int) {
        self.connectionAttemptID += 1
        let attemptID = self.connectionAttemptID
        tunnelQueue.schedule(after: .milliseconds(delay)) { [weak self] in
            guard let self = self else {
                return
            }
            guard attemptID == self.connectionAttemptID,
                  case .stopped(let restartMode) = self.state,
                  restartMode == .restartAfterDelay || restartMode == .restartImmediately else {
                log.info("Scheduled reconnection is not applicable anymore (state=\(self.state))")
                return
            }
            self.startReconnecting(session: session)
        }
    }
}

extension OpenVPNAdapter: OpenVPNSessionDelegate {

    // MARK: OpenVPNSessionDelegate (tunnel queue)

    public func sessionDidStart(_ session: OpenVPNSession, remoteAddress: String, options: OpenVPN.Configuration) {
        log.info("Session did start")

        log.info("Returned ifconfig parameters:")
        log.info("\tRemote: \(remoteAddress.maskedDescription)")
        log.info("\tIPv4: \(options.ipv4?.description ?? "not configured")")
        log.info("\tIPv6: \(options.ipv6?.description ?? "not configured")")
        if let routingPolicies = options.routingPolicies {
            log.info("\tGateway: \(routingPolicies.map { $0.rawValue })")
        } else {
            log.info("\tGateway: not configured")
        }
        if let dnsServers = options.dnsServers, !dnsServers.isEmpty {
            log.info("\tDNS: \(dnsServers.map { $0.maskedDescription })")
        } else {
            log.info("\tDNS: not configured")
        }
        if let searchDomains = options.searchDomains, !searchDomains.isEmpty {
            log.info("\tSearch domains: \(searchDomains.maskedDescription)")
        } else {
            log.info("\tSearch domains: not configured")
        }

        if options.httpProxy != nil || options.httpsProxy != nil || options.proxyAutoConfigurationURL != nil {
            log.info("\tProxy:")
            if let proxy = options.httpProxy {
                log.info("\t\tHTTP: \(proxy.maskedDescription)")
            }
            if let proxy = options.httpsProxy {
                log.info("\t\tHTTPS: \(proxy.maskedDescription)")
            }
            if let pacURL = options.proxyAutoConfigurationURL {
                log.info("\t\tPAC: \(pacURL)")
            }
            if let bypass = options.proxyBypassDomains {
                log.info("\t\tBypass domains: \(bypass.maskedDescription)")
            }
        }

        if let serverConfig = serverConfiguration() {
            delegate?.sessionDidStart(serverConfiguration: serverConfig)
        }

        bringNetworkUp(remoteAddress: remoteAddress, localOptions: session.configuration, options: options) { (error) in

            // FIXME: XPC queue

            if let error = error {
                log.error("Failed to configure tunnel: \(error)")
                self.tunnelQueue.async {
                    self.failConnectionAttempt(with: error)
                }
                return
            }

            log.info("Tunnel interface is now UP")

            guard let packetTunnelProvider = self.packetTunnelProvider else {
                log.info("Missing packet tunnel provider")
                return
            }

            session.setTunnel(tunnel: NETunnelInterface(impl: packetTunnelProvider.packetFlow))

            if case .startingSession(let socket, let completionHandler) = self.state {
                self.state = .started(socket: socket)
                log.info("sessionDidStart: Calling start completion handler")
                completionHandler(nil)
            }
        }
    }

    public func sessionDidStop(_: OpenVPNSession, withError error: Error?, shouldReconnect: Bool) {

        if let error = error {
            log.error("Session did stop with error: \(error)")
        } else {
            log.info("Session did stop")
        }
        delegate?.sessionDidStop(error: error)

        self.shouldReconnect = shouldReconnect
        socket?.shutdown(shouldReconnect: shouldReconnect)
    }

    private func bringNetworkUp(remoteAddress: String, localOptions: OpenVPN.Configuration, options: OpenVPN.Configuration, completionHandler: @escaping (Error?) -> Void) {
        let routingPolicies = localOptions.routingPolicies ?? options.routingPolicies
        let isIPv4Gateway = routingPolicies?.contains(.IPv4) ?? false
        let isIPv6Gateway = routingPolicies?.contains(.IPv6) ?? false
        let isGateway = isIPv4Gateway || isIPv6Gateway

        var ipv4Settings: NEIPv4Settings?
        if let ipv4 = options.ipv4 {
            var routes: [NEIPv4Route] = []
            var excludedRoutes: [NEIPv4Route] = []

            // route all traffic to VPN?
            if isIPv4Gateway {
                let defaultRoute = NEIPv4Route.default()
                defaultRoute.gatewayAddress = ipv4.defaultGateway
                routes.append(defaultRoute)
//                for network in ["0.0.0.0", "128.0.0.0"] {
//                    let route = NEIPv4Route(destinationAddress: network, subnetMask: "128.0.0.0")
//                    route.gatewayAddress = ipv4.defaultGateway
//                    routes.append(route)
//                }
                log.info("Routing.IPv4: Setting default gateway to \(ipv4.defaultGateway.maskedDescription)")
            }

            for r in ipv4.routes {
                let ipv4Route = NEIPv4Route(destinationAddress: r.destination, subnetMask: r.mask)
                ipv4Route.gatewayAddress = r.gateway
                routes.append(ipv4Route)
                log.info("Routing.IPv4: Adding route \(r.destination.maskedDescription)/\(r.mask) -> \(r.gateway ?? "-")")
            }

            for r in ipv4.excludedRoutes {
                let ipv4Route = NEIPv4Route(destinationAddress: r.destination, subnetMask: r.mask)
                ipv4Route.gatewayAddress = nil
                excludedRoutes.append(ipv4Route)
                log.info("Routing.IPv4: Excluding route \(r.destination.maskedDescription)/\(r.mask)")
            }

            ipv4Settings = NEIPv4Settings(addresses: [ipv4.address], subnetMasks: [ipv4.addressMask])
            ipv4Settings?.includedRoutes = routes
            ipv4Settings?.excludedRoutes = excludedRoutes
        }

        var ipv6Settings: NEIPv6Settings?
        if let ipv6 = options.ipv6 {
            var routes: [NEIPv6Route] = []
            var excludedRoutes: [NEIPv6Route] = []

            // route all traffic to VPN?
            if isIPv6Gateway {
                let defaultRoute = NEIPv6Route.default()
                defaultRoute.gatewayAddress = ipv6.defaultGateway
                routes.append(defaultRoute)
//                for network in ["2000::", "3000::"] {
//                    let route = NEIPv6Route(destinationAddress: network, networkPrefixLength: 4)
//                    route.gatewayAddress = ipv6.defaultGateway
//                    routes.append(route)
//                }
                log.info("Routing.IPv6: Setting default gateway to \(ipv6.defaultGateway.maskedDescription)")
            }

            for r in ipv6.routes {
                let ipv6Route = NEIPv6Route(destinationAddress: r.destination, networkPrefixLength: r.prefixLength as NSNumber)
                ipv6Route.gatewayAddress = r.gateway
                routes.append(ipv6Route)
                log.info("Routing.IPv6: Adding route \(r.destination.maskedDescription)/\(r.prefixLength) -> \(r.gateway ?? "-")")
            }

            for r in ipv6.excludedRoutes {
                let ipv6Route = NEIPv6Route(destinationAddress: r.destination, networkPrefixLength: r.prefixLength as NSNumber)
                ipv6Route.gatewayAddress = nil
                excludedRoutes.append(ipv6Route)
                log.info("Routing.IPv6: Excluding route \(r.destination.maskedDescription)/\(r.prefixLength)")
            }

            ipv6Settings = NEIPv6Settings(addresses: [ipv6.address], networkPrefixLengths: [ipv6.addressPrefixLength as NSNumber])
            ipv6Settings?.includedRoutes = routes
            ipv6Settings?.excludedRoutes = excludedRoutes
        }

        // shut down if default gateway is not attainable
        var hasGateway = false
        if isIPv4Gateway && (ipv4Settings != nil) {
            hasGateway = true
        }
        if isIPv6Gateway && (ipv6Settings != nil) {
            hasGateway = true
        }
        guard !isGateway || hasGateway else {
            session?.shutdown(error: OpenVPNProviderError.gatewayUnattainable)
            return
        }

        var dnsSettings: NEDNSSettings?
        if cfg.configuration.isDNSEnabled ?? true {
            var dnsServers: [String] = []
            if #available(iOS 14, macOS 11, *) {
                switch cfg.configuration.dnsProtocol {
                case .https:
                    dnsServers = cfg.configuration.dnsServers ?? []
                    guard let serverURL = cfg.configuration.dnsHTTPSURL else {
                        break
                    }
                    let specific = NEDNSOverHTTPSSettings(servers: dnsServers)
                    specific.serverURL = serverURL
                    dnsSettings = specific
                    log.info("DNS over HTTPS: Using servers \(dnsServers.maskedDescription)")
                    log.info("\tHTTPS URL: \(serverURL.maskedDescription)")

                case .tls:
                    dnsServers = cfg.configuration.dnsServers ?? []
                    guard let serverName = cfg.configuration.dnsTLSServerName else {
                        break
                    }
                    let specific = NEDNSOverTLSSettings(servers: dnsServers)
                    specific.serverName = serverName
                    dnsSettings = specific
                    log.info("DNS over TLS: Using servers \(dnsServers.maskedDescription)")
                    log.info("\tTLS server name: \(serverName.maskedDescription)")

                default:
                    break
                }
            }

            // fall back
            if dnsSettings == nil {
                dnsServers = []
                if let servers = cfg.configuration.dnsServers,
                   !servers.isEmpty {
                    dnsServers = servers
                } else if let servers = options.dnsServers {
                    dnsServers = servers
                }
                if !dnsServers.isEmpty {
                    log.info("DNS: Using servers \(dnsServers.maskedDescription)")
                    dnsSettings = NEDNSSettings(servers: dnsServers)
                } else {
    //                log.warning("DNS: No servers provided, using fall-back servers: \(fallbackDNSServers.maskedDescription)")
    //                dnsSettings = NEDNSSettings(servers: fallbackDNSServers)
                    log.warning("DNS: No settings provided, using current network settings")
                }
            }

            // "hack" for split DNS (i.e. use VPN only for DNS)
            if !isGateway {
                dnsSettings?.matchDomains = [""]
            }
            
            if let searchDomains = cfg.configuration.searchDomains ?? options.searchDomains {
                log.info("DNS: Using search domains \(searchDomains.maskedDescription)")
                dnsSettings?.domainName = searchDomains.first
                dnsSettings?.searchDomains = searchDomains
                if !isGateway {
                    dnsSettings?.matchDomains = dnsSettings?.searchDomains
                }
            }
            
            // add direct routes to DNS servers
            if !isGateway {
                for server in dnsServers {
                    if server.contains(":") {
                        ipv6Settings?.includedRoutes?.insert(NEIPv6Route(destinationAddress: server, networkPrefixLength: 128), at: 0)
                    } else {
                        ipv4Settings?.includedRoutes?.insert(NEIPv4Route(destinationAddress: server, subnetMask: "255.255.255.255"), at: 0)
                    }
                }
            }
        }
        
        var proxySettings: NEProxySettings?
        if cfg.configuration.isProxyEnabled ?? true {
            if let httpsProxy = cfg.configuration.httpsProxy ?? options.httpsProxy {
                proxySettings = NEProxySettings()
                proxySettings?.httpsServer = httpsProxy.neProxy()
                proxySettings?.httpsEnabled = true
                log.info("Routing: Setting HTTPS proxy \(httpsProxy.address.maskedDescription):\(httpsProxy.port)")
            }
            if let httpProxy = cfg.configuration.httpProxy ?? options.httpProxy {
                if proxySettings == nil {
                    proxySettings = NEProxySettings()
                }
                proxySettings?.httpServer = httpProxy.neProxy()
                proxySettings?.httpEnabled = true
                log.info("Routing: Setting HTTP proxy \(httpProxy.address.maskedDescription):\(httpProxy.port)")
            }
            if let pacURL = cfg.configuration.proxyAutoConfigurationURL ?? options.proxyAutoConfigurationURL {
                if proxySettings == nil {
                    proxySettings = NEProxySettings()
                }
                proxySettings?.proxyAutoConfigurationURL = pacURL
                proxySettings?.autoProxyConfigurationEnabled = true
                log.info("Routing: Setting PAC \(pacURL.maskedDescription)")
            }

            // only set if there is a proxy (proxySettings set to non-nil above)
            if let bypass = cfg.configuration.proxyBypassDomains ?? options.proxyBypassDomains {
                proxySettings?.exceptionList = bypass
                log.info("Routing: Setting proxy by-pass list: \(bypass.maskedDescription)")
            }
        }

        // block LAN if desired
        if routingPolicies?.contains(.blockLocal) ?? false {
            let table = RoutingTable()
            if isIPv4Gateway,
                let gateway = table.defaultGateway4()?.gateway(),
                let route = table.broadestRoute4(matchingDestination: gateway) {

                log.info("Block local: Broadest route4 matching default gateway \(gateway) is \(route)")

                route.partitioned()?.forEach {
                    let destination = $0.network()
                    guard let netmask = $0.networkMask() else {
                        return
                    }
                    
                    log.info("Block local: Suppressing IPv4 route \(destination)/\($0.prefix())")
                    
                    let included = NEIPv4Route(destinationAddress: destination, subnetMask: netmask)
                    included.gatewayAddress = options.ipv4?.defaultGateway
                    ipv4Settings?.includedRoutes?.append(included)
                }
            }
            if isIPv6Gateway,
                let gateway = table.defaultGateway6()?.gateway(),
                let route = table.broadestRoute6(matchingDestination: gateway) {

                log.info("Block local: Broadest route6 matching default gateway \(gateway) is \(route)")

                route.partitioned()?.forEach {
                    let destination = $0.network()
                    let prefix = $0.prefix()
                    
                    log.info("Block local: Suppressing IPv6 route \(destination)/\($0.prefix())")

                    let included = NEIPv6Route(destinationAddress: destination, networkPrefixLength: prefix as NSNumber)
                    included.gatewayAddress = options.ipv6?.defaultGateway
                    ipv6Settings?.includedRoutes?.append(included)
                }
            }
        }
        
        let newSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
        newSettings.ipv4Settings = ipv4Settings
        newSettings.ipv6Settings = ipv6Settings
        newSettings.dnsSettings = dnsSettings
        newSettings.proxySettings = proxySettings
        if let mtu = cfg.configuration.mtu, mtu > 0 {
            newSettings.mtu = NSNumber(value: mtu)
        }

        self.packetTunnelProvider?.setTunnelNetworkSettings(
            newSettings, completionHandler: completionHandler)
    }
}

extension OpenVPNAdapter {
    private func tryNextEndpoint() -> Bool {
        strategy.tryNextEndpoint()
        return true
    }

    private func flushLog() {
        if let flushLogHandler = self.flushLogHandler {
            log.info("Flushing log...")
            flushLogHandler()
        } else {
            log.info("No flush log handler is set")
        }
    }

    private func logCurrentSSID() {
        InterfaceObserver.fetchCurrentSSID {
            if let ssid = $0 {
                log.debug("Current SSID: '\(ssid.maskedDescription)'")
            } else {
                log.debug("Current SSID: none (disconnected from WiFi)")
            }
        }
    }

//    private func anyPointer(_ object: Any?) -> UnsafeMutableRawPointer {
//        let anyObject = object as AnyObject
//        return Unmanaged<AnyObject>.passUnretained(anyObject).toOpaque()
//    }

}

private extension Proxy {
    func neProxy() -> NEProxyServer {
        return NEProxyServer(address: address, port: Int(port))
    }
}
