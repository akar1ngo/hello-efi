//! DHCP client implementation using the Simple Network Protocol (SNP).
//!
//! This module provides a high-level interface for performing DHCP flow (Discover, Offer, Request,
//! Acknowledge) and returning the assigned IPv4 address from the ACK response.

use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::time::Duration;
use log::info;
use uefi::boot::stall;
use uefi::proto::network::EfiMacAddr;
use uefi::proto::network::snp::{ReceiveFlags, SimpleNetwork};
use uefi::{boot::ScopedProtocol, prelude::*};

use super::{DhcpOption, DhcpPacket, HardwareType, MessageType};

const ETHERTYPE_IPV4: u16 = 0x0800;
const PROTOCOL_UDP: u8 = 17;
const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_SERVER_PORT: u16 = 67;
const ETH_BROADCAST: [u8; 6] = [0xff; 6];

/// Perform DHCP DORA and return the assigned IPv4 address from the ACK.
pub fn do_dhcp_dora(snp: &mut ScopedProtocol<SimpleNetwork>) -> Result<Ipv4Addr, Status> {
    log::info!("Starting DHCP DORA");

    log::info!("Setting receive filters for broadcast and multicast...");
    snp.receive_filters(
        ReceiveFlags::BROADCAST | ReceiveFlags::UNICAST,
        ReceiveFlags::MULTICAST,
        false,
        None,
    )
    .map_err(|e| {
        info!("its over... {:?}", e);
        e.status()
    })?;

    let current_address = snp.mode().current_address;
    let mac: [u8; 6] = current_address.into();
    log::info!("MAC address is {:?}", current_address);

    // let xid = u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]).wrapping_add(0x1234);
    let xid = 0xdecafbad;

    log::info!("Sending DHCP DISCOVER");
    let discover = make_discover_packet(mac, xid);
    send_dhcp_over_ipv4(snp, &discover, &mac, &ETH_BROADCAST)?;

    log::info!("Awaiting DHCP OFFER");
    let offer = wait_for_dhcp_message(snp, xid, MessageType::Offer, &mac, Duration::from_secs(4))?;
    info!("Got OFFER yiaddr = {}", offer.yiaddr);

    log::info!("Sending DHCP REQUEST");
    let server_id = offer.get_server_identifier().ok_or_else(|| {
        info!("Offer missing server-id");
        Status::ABORTED
    })?;
    let request = make_request_packet(mac, xid, offer.yiaddr, server_id);
    send_dhcp_over_ipv4(snp, &request, &mac, &ETH_BROADCAST)?;

    log::info!("Awaiting DHCP ACK");
    let ack = wait_for_dhcp_message(snp, xid, MessageType::Ack, &mac, Duration::from_secs(4))?;
    info!("Got ACK yiaddr = {}", ack.yiaddr);

    Ok(ack.yiaddr)
}

fn make_discover_packet(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut p = DhcpPacket::new();
    p.xid = xid;
    p.flags = 0x8000; // broadcast bit set so servers may use broadcast for reply
    p.set_mac_address(mac);

    p.add_option(DhcpOption::MessageType as u8, &[MessageType::Discover as u8]);

    // client identifier (htype + MAC) - common practice
    let mut client_id = [0u8; 7];
    client_id[0] = HardwareType::Ethernet as u8;
    client_id[1..].copy_from_slice(&mac);

    p.add_option(DhcpOption::ClientIdentifier as u8, &client_id);

    p.add_option(
        DhcpOption::ParameterRequestList as u8,
        &[
            1,  // subnet mask
            3,  // router
            6,  // dns
            15, // domain
            51, // lease
            54, // server-id
        ],
    );

    p.to_bytes()
}

fn make_request_packet(mac: [u8; 6], xid: u32, requested: Ipv4Addr, server_id: Ipv4Addr) -> Vec<u8> {
    let mut p = DhcpPacket::new();
    p.xid = xid;
    p.flags = 0x8000;
    p.set_mac_address(mac);

    p.add_option(DhcpOption::MessageType as u8, &[MessageType::Request as u8]);
    p.add_ip_option(DhcpOption::RequestedIpAddress as u8, requested);
    p.add_ip_option(DhcpOption::ServerIdentifier as u8, server_id);

    let mut client_id = [0u8; 7];
    client_id[0] = HardwareType::Ethernet as u8;
    client_id[1..].copy_from_slice(&mac);

    p.add_option(DhcpOption::ClientIdentifier as u8, &client_id);

    p.to_bytes()
}

fn send_dhcp_over_ipv4(
    snp: &mut ScopedProtocol<SimpleNetwork>,
    dhcp_payload: &[u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
) -> Result<(), Status> {
    let udp_packet = build_udp_packet(
        DHCP_CLIENT_PORT,
        DHCP_SERVER_PORT,
        dhcp_payload,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
    );

    let ip_packet = build_ipv4_packet(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, &udp_packet, 64);

    let header_size = snp.mode().media_header_size as usize;
    let max_packet_size = snp.mode().max_packet_size as usize;
    let total_len = header_size
        .checked_add(ip_packet.len())
        .ok_or(Status::INVALID_PARAMETER)?;

    if total_len > max_packet_size {
        info!(
            "Frame {} bytes > max_packet_size {} -> cannot transmit",
            total_len, max_packet_size
        );
        return Err(Status::BUFFER_TOO_SMALL);
    }

    // Reserve header_size bytes for the ethernet frame header; NIC will fill them.
    let mut frame = vec![0u8; total_len];
    frame[header_size..].copy_from_slice(&ip_packet);

    log::info!(
        "transmit: header_size={} total_len={} media_present={:?}",
        header_size,
        total_len,
        snp.mode().media_present
    );

    snp.transmit(
        header_size,
        &frame,
        Some(EfiMacAddr::from(*src_mac)),
        Some(EfiMacAddr::from(*dst_mac)),
        Some(ETHERTYPE_IPV4),
    )
    .map_err(|e| {
        log::info!("SNP transmit failed: {:?}", e);
        e.status()
    })
}

fn wait_for_dhcp_message(
    snp: &mut ScopedProtocol<SimpleNetwork>,
    xid: u32,
    want_type: MessageType,
    client_mac: &[u8; 6],
    timeout: Duration,
) -> Result<DhcpPacket, Status> {
    let max_frame = snp.mode().max_packet_size as usize + 64;
    let mut buffer = vec![0u8; max_frame];

    let poll_sleep = Duration::from_millis(100);
    let mut waited = Duration::from_millis(0);

    loop {
        let mut header_size: usize = 0;
        let mut src_mac = EfiMacAddr::default();
        let mut dst_mac = EfiMacAddr::default();
        let mut proto: u16 = 0;

        match snp.receive(
            &mut buffer,
            Some(&mut header_size),
            Some(&mut src_mac),
            Some(&mut dst_mac),
            Some(&mut proto),
        ) {
            Ok(used) => {
                if proto != ETHERTYPE_IPV4 {
                    // Ignore non-IPv4 frames
                    continue;
                }

                if let Some(dhcp_payload) = extract_dhcp_from_frame(&buffer[..used], header_size)
                    && let Ok(pkt) = DhcpPacket::from_bytes(dhcp_payload)
                    && pkt.xid == xid
                    && pkt.get_mac_address() == *client_mac
                    && pkt.get_message_type() == Some(want_type)
                {
                    return Ok(pkt);
                }
            }
            Err(e) => {
                // SnpReceive often returns EFI_NOT_READY when no packets are available.
                if e.status() == Status::NOT_READY {
                    // fallthrough to wait and retry
                } else {
                    return Err(e.status());
                }
            }
        }

        if waited >= timeout {
            return Err(Status::TIMEOUT);
        }
        stall(poll_sleep);
        waited += poll_sleep;
    }
}

fn extract_dhcp_from_frame(frame: &[u8], header_size: usize) -> Option<&[u8]> {
    // SNP returns the whole ethernet frame. The IP packet begins after the header.
    let ip_off = header_size;
    if frame.len() < ip_off + 20 {
        return None;
    }

    let ver_ihl = frame[ip_off];
    if (ver_ihl >> 4) != 4 {
        return None; // not IPv4
    }

    let ihl = ((ver_ihl & 0x0f) as usize) * 4;
    if frame.len() < ip_off + ihl + 8 {
        return None;
    }

    let protocol = frame[ip_off + 9];
    if protocol != PROTOCOL_UDP {
        return None;
    }

    let udp_off = ip_off + ihl;

    let src_port = u16::from_be_bytes([frame[udp_off], frame[udp_off + 1]]);
    let dst_port = u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]);
    if src_port != DHCP_SERVER_PORT || dst_port != DHCP_CLIENT_PORT {
        return None;
    }

    let dhcp_off = udp_off + 8;
    if frame.len() < dhcp_off {
        return None;
    }

    let udp_len = u16::from_be_bytes([frame[udp_off + 4], frame[udp_off + 5]]) as usize;
    let dhcp_len = udp_len.saturating_sub(8);
    if frame.len() < dhcp_off + dhcp_len {
        // the driver might have returned the whole packet without trimming; in that case
        // try to parse from dhcp_off to end-of-frame
        return Some(&frame[dhcp_off..]);
    }
    Some(&frame[dhcp_off..dhcp_off + dhcp_len])
}

fn build_udp_packet(src_port: u16, dst_port: u16, payload: &[u8], src_ip: Ipv4Addr, dst_ip: Ipv4Addr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + payload.len());
    let udp_len = (8 + payload.len()) as u16;
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(&udp_len.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    buf.extend_from_slice(payload);

    let csum = udp_checksum(src_ip, dst_ip, &buf);
    buf[6] = (csum >> 8) as u8;
    buf[7] = (csum & 0xff) as u8;
    buf
}

fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8], ttl: u8) -> Vec<u8> {
    let ver_ihl = 0x45u8;
    let total_len = (20 + payload.len()) as u16;
    let mut buf = Vec::with_capacity(20 + payload.len());
    buf.push(ver_ihl);
    buf.push(0); // dscp/ecn
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // id
    buf.extend_from_slice(&0u16.to_be_bytes()); // flags/frag offset
    buf.push(ttl);
    buf.push(PROTOCOL_UDP);
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());

    // compute header checksum for first 20 bytes
    let ch = ipv4_checksum(&buf[..20]);
    buf[10] = (ch >> 8) as u8;
    buf[11] = (ch & 0xff) as u8;

    buf.extend_from_slice(payload);
    buf
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < 20 {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_and_payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let sa = src.octets();
    let da = dst.octets();
    // pseudo header
    sum += u16::from_be_bytes([sa[0], sa[1]]) as u32;
    sum += u16::from_be_bytes([sa[2], sa[3]]) as u32;
    sum += u16::from_be_bytes([da[0], da[1]]) as u32;
    sum += u16::from_be_bytes([da[2], da[3]]) as u32;
    sum += (PROTOCOL_UDP as u32) & 0xff;
    sum += (udp_and_payload.len() as u32) & 0xffff;

    // udp header + payload
    let mut i = 0usize;
    while i + 1 < udp_and_payload.len() {
        sum += u16::from_be_bytes([udp_and_payload[i], udp_and_payload[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_and_payload.len() {
        sum += (udp_and_payload[i] as u32) << 8;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0 { 0xffff } else { c }
}
