//! DHCP Packet handling

use alloc::vec::Vec;
use core::net::Ipv4Addr;
use thiserror::Error;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl TryFrom<u8> for MessageType {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(MessageType::Discover),
            2 => Ok(MessageType::Offer),
            3 => Ok(MessageType::Request),
            4 => Ok(MessageType::Decline),
            5 => Ok(MessageType::Ack),
            6 => Ok(MessageType::Nak),
            7 => Ok(MessageType::Release),
            8 => Ok(MessageType::Inform),
            _ => Err(()),
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DhcpOption {
    RequestedIpAddress = 50,
    MessageType = 53,
    ServerIdentifier = 54,
    ParameterRequestList = 55,
    ClientIdentifier = 61,
    End = 255,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HardwareType {
    Ethernet = 1,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OpCode {
    BootRequest = 1,
    BootReply = 2,
}

pub struct DhcpPacket {
    pub op: OpCode,
    pub htype: HardwareType,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
    pub sname: [u8; 64],
    pub file: [u8; 128],
    pub options: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum DhcpParseError {
    #[error("DHCP packet too short")]
    TooShort,
    #[error("Invalid DHCP operation code {0}")]
    InvalidOpCode(u8),
    #[error("Unsupported hardware type {0}")]
    UnsupportedHardwareType(u8),
}

impl DhcpPacket {
    pub fn new() -> Self {
        Self {
            op: OpCode::BootRequest,
            htype: HardwareType::Ethernet,
            hlen: 6,
            hops: 0,
            xid: 0,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: [0; 16],
            sname: [0; 64],
            file: [0; 128],
            options: Vec::new(),
        }
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, DhcpParseError> {
        if data.len() < 236 {
            return Err(DhcpParseError::TooShort);
        }

        let op = match data[0] {
            1 => OpCode::BootRequest,
            2 => OpCode::BootReply,
            x => return Err(DhcpParseError::InvalidOpCode(x)),
        };

        let htype = match data[1] {
            1 => HardwareType::Ethernet,
            x => return Err(DhcpParseError::UnsupportedHardwareType(x)),
        };

        let hlen = data[2];
        let hops = data[3];
        let xid = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let secs = u16::from_be_bytes([data[8], data[9]]);
        let flags = u16::from_be_bytes([data[10], data[11]]);

        let ciaddr = Ipv4Addr::from([data[12], data[13], data[14], data[15]]);
        let yiaddr = Ipv4Addr::from([data[16], data[17], data[18], data[19]]);
        let siaddr = Ipv4Addr::from([data[20], data[21], data[22], data[23]]);
        let giaddr = Ipv4Addr::from([data[24], data[25], data[26], data[27]]);

        let mut chaddr = [0; 16];
        chaddr.copy_from_slice(&data[28..44]);

        let mut sname = [0; 64];
        sname.copy_from_slice(&data[44..108]);

        let mut file = [0; 128];
        file.copy_from_slice(&data[108..236]);

        // Parse options
        let mut options = Vec::new();
        if data.len() > 236 {
            // Check for magic cookie (0x63825363)
            if data.len() >= 240 && data[236..240] == [0x63, 0x82, 0x53, 0x63] {
                options = data[240..].to_vec();
            }
        }

        Ok(DhcpPacket {
            op,
            htype,
            hlen,
            hops,
            xid,
            secs,
            flags,
            ciaddr,
            yiaddr,
            siaddr,
            giaddr,
            chaddr,
            sname,
            file,
            options,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut packet = Vec::with_capacity(576); // Minimum DHCP packet size

        packet.push(self.op as u8);
        packet.push(self.htype as u8);
        packet.push(self.hlen);
        packet.push(self.hops);
        packet.extend_from_slice(&self.xid.to_be_bytes());
        packet.extend_from_slice(&self.secs.to_be_bytes());
        packet.extend_from_slice(&self.flags.to_be_bytes());
        packet.extend_from_slice(&self.ciaddr.octets());
        packet.extend_from_slice(&self.yiaddr.octets());
        packet.extend_from_slice(&self.siaddr.octets());
        packet.extend_from_slice(&self.giaddr.octets());
        packet.extend_from_slice(&self.chaddr);
        packet.extend_from_slice(&self.sname);
        packet.extend_from_slice(&self.file);

        // Add magic cookie
        packet.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);

        // Add options
        packet.extend_from_slice(&self.options);

        // Pad to minimum size if needed
        while packet.len() < 300 {
            packet.push(0);
        }

        packet
    }

    pub fn get_mac_address(&self) -> [u8; 6] {
        let mut mac = [0; 6];
        mac.copy_from_slice(&self.chaddr[..6]);
        mac
    }

    pub fn set_mac_address(&mut self, mac: [u8; 6]) {
        self.chaddr[..6].copy_from_slice(&mac);
    }

    pub fn get_option(&self, option_code: u8) -> Option<Vec<u8>> {
        let mut i = 0;
        while i < self.options.len() {
            let code = self.options[i];
            if code == 255 {
                // End option
                break;
            }
            if code == 0 {
                // Pad option
                i += 1;
                continue;
            }

            if i + 1 >= self.options.len() {
                break;
            }

            let length = self.options[i + 1] as usize;
            if code == option_code {
                if i + 2 + length <= self.options.len() {
                    return Some(self.options[i + 2..i + 2 + length].to_vec());
                }
                break;
            }

            i += 2 + length;
        }
        None
    }

    pub fn get_message_type(&self) -> Option<MessageType> {
        self.get_option(DhcpOption::MessageType as u8)
            .and_then(|data| data.first().copied())
            .and_then(|value| MessageType::try_from(value).ok())
    }

    pub fn get_server_identifier(&self) -> Option<Ipv4Addr> {
        self.get_option(DhcpOption::ServerIdentifier as u8).and_then(|data| {
            if data.len() == 4 {
                Some(Ipv4Addr::from([data[0], data[1], data[2], data[3]]))
            } else {
                None
            }
        })
    }

    pub fn add_option(&mut self, code: u8, data: &[u8]) {
        // Remove end option if present - search from the end to find the actual end option
        if let Some(pos) = self.options.iter().rposition(|&x| x == 255) {
            // Only truncate if this 255 is actually an end option (not part of data)
            // Check if it's at a valid option boundary
            if pos == self.options.len() - 1 {
                // Last byte is 255, likely an end option
                self.options.truncate(pos);
            } else {
                // Find the real end by parsing options properly
                let mut real_end = None;
                let mut i = 0;
                while i < self.options.len() {
                    let option_code = self.options[i];
                    if option_code == DhcpOption::End as u8 {
                        real_end = Some(i);
                        break;
                    }
                    if option_code == 0 {
                        i += 1;
                        continue;
                    }
                    if i + 1 >= self.options.len() {
                        break;
                    }
                    let length = self.options[i + 1] as usize;
                    i += 2 + length;
                }
                if let Some(end_pos) = real_end {
                    self.options.truncate(end_pos);
                }
            }
        }

        self.options.push(code);
        self.options.push(data.len() as u8);
        self.options.extend_from_slice(data);
        self.options.push(DhcpOption::End as u8);
    }

    pub fn add_ip_option(&mut self, code: u8, ip: Ipv4Addr) {
        self.add_option(code, &ip.octets());
    }
}
