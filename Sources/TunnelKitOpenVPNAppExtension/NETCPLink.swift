//
//  NETCPLink.swift
//  TunnelKit
//
//  Created by Davide De Rosa on 5/23/19.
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

import Foundation
import NetworkExtension
import TunnelKitCore
import TunnelKitAppExtension
import CTunnelKitOpenVPNProtocol

class NETCPLink: LinkInterface {
    private let impl: NWConnection
    
    private let maxPacketSize: Int
    
    let xorMask: UInt8
    
    init(impl: NWConnection, maxPacketSize: Int? = nil, xorMask: UInt8?) {
        self.impl = impl
        self.maxPacketSize = maxPacketSize ?? (512 * 1024)
        self.xorMask = xorMask ?? 0
    }
    
    // MARK: LinkInterface
    
    let isReliable: Bool = true
    
    var remoteAddress: String? {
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
    
    var packetBufferSize: Int {
        return maxPacketSize
    }
    
    func setReadHandler(queue: DispatchQueue, _ handler: @escaping ([Data]?, Error?) -> Void) {
        loopReadPackets(queue, Data(), handler)
    }
    
    private func loopReadPackets(_ queue: DispatchQueue, _ buffer: Data, _ handler: @escaping ([Data]?, Error?) -> Void) {
        impl.receive(minimumIncompleteLength: 2, maximumLength: packetBufferSize) { [weak self] (data, context, isComplete, error) in
            guard let self = self else {
                return
            }
            guard (error == nil), let data = data else {
                handler(nil, error)
                return
            }
            var newBuffer = buffer
            newBuffer.append(contentsOf: data)
            var until = 0
            let packets = PacketStream.packets(fromStream: newBuffer, until: &until, xorMask: self.xorMask)
            newBuffer = newBuffer.subdata(in: until..<newBuffer.count)
            handler(packets, nil)
            self.loopReadPackets(queue, newBuffer, handler)
        }
    }
    
    func writePacket(_ packet: Data, completionHandler: ((Error?) -> Void)?) {
        let stream = PacketStream.stream(fromPacket: packet, xorMask: xorMask)
        impl.send(content: stream, completion: .contentProcessed({ completionHandler?($0) }))
    }
    
    func writePackets(_ packets: [Data], completionHandler: ((Error?) -> Void)?) {
        let stream = PacketStream.stream(fromPackets: packets, xorMask: xorMask)
        impl.send(content: stream, completion: .contentProcessed({ completionHandler?($0) }))
    }
}
