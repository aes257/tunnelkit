//
//  NEUDPLink.swift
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

class NEUDPLink: LinkInterface {
    private let impl: NWConnection
    
    private let maxDatagrams: Int
    
    let xorMask: UInt8
    
    init(impl: NWConnection, maxDatagrams: Int? = nil, xorMask: UInt8?) {
        self.impl = impl
        self.maxDatagrams = maxDatagrams ?? 200
        self.xorMask = xorMask ?? 0
    }
    
    // MARK: LinkInterface
    
    let isReliable: Bool = false
    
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
        return maxDatagrams
    }
    
    func setReadHandler(queue: DispatchQueue, _ handler: @escaping ([Data]?, Error?) -> Void) {
        loopReadPackets(queue, handler)
    }

    private func loopReadPackets(_ queue: DispatchQueue, _ handler: @escaping ([Data]?, Error?) -> Void) {
        impl.receiveMessage { [weak self] (packet, context, isComplete, error) in
            guard let self = self else {
                return
            }
            guard (error == nil), let packet = packet else {
                handler(nil, error)
                return
            }
            if self.xorMask != 0 {
                handler([Data(bytes: packet.map { $0 ^ self.xorMask }, count: packet.count)], nil)
            } else {
                handler([packet], nil)
            }
            self.loopReadPackets(queue, handler)
        }
    }
    
    func writePacket(_ packet: Data, completionHandler: ((Error?) -> Void)?) {
        var dataToUse: Data
        if xorMask != 0 {
            dataToUse = Data(bytes: packet.map { $0 ^ xorMask }, count: packet.count)
        } else {
            dataToUse = packet
        }
        impl.send(content: dataToUse, completion: .contentProcessed({ completionHandler?($0) }))
    }
    
    func writePackets(_ packets: [Data], completionHandler: ((Error?) -> Void)?) {
        var packetsToUse: [Data]
        if xorMask != 0 {
            packetsToUse = packets.map { packet in
                Data(bytes: packet.map { $0 ^ xorMask }, count: packet.count)
            }
        } else {
            packetsToUse = packets
        }
        impl.batch {
            for packet in packetsToUse {
                impl.send(content: packet, isComplete: true, completion: .contentProcessed({ completionHandler?($0) }))
            }
        }
    }
}
