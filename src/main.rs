#![no_main]
#![no_std]

extern crate alloc;

mod dhcp;

use core::time::Duration;
use log::info;
use uefi::{
    allocator::Allocator,
    boot::{SearchType, locate_handle_buffer, open_protocol_exclusive},
    prelude::*,
    proto::network::snp::{NetworkState, SimpleNetwork},
    runtime::ResetType,
};

#[global_allocator]
static GLOBAL_ALLOCATOR: Allocator = Allocator;

type AppResult<T> = Result<T, Status>;

#[entry]
fn main() -> Status {
    uefi::helpers::init().unwrap();

    let status = demo_snp_dhcp().unwrap_or_else(|e| {
        log::error!("Caught error: {:?}", e);
        e
    });

    boot::stall(Duration::from_secs(10));

    uefi::runtime::reset(ResetType::SHUTDOWN, status, None)
}

fn demo_snp_dhcp() -> AppResult<Status> {
    let handles = locate_handle_buffer(SearchType::from_proto::<SimpleNetwork>()).map_err(|e| {
        info!("Failed to locate SNP handles: {:?}", e);
        e.status()
    })?;

    if handles.is_empty() {
        info!("No SNP handles found");
        return Err(Status::NOT_FOUND);
    }

    // Keep the last error so we can return something sensible if all handles fail.
    let mut last_status: Option<Status> = None;

    for &handle in handles.iter() {
        info!("Trying SNP handle: {:?}", handle);

        let mut snp = match open_protocol_exclusive::<SimpleNetwork>(handle) {
            Ok(s) => s,
            Err(e) => {
                let s = e.status();
                info!("Failed to open SNP on {:?}: {:?}", handle, s);
                last_status = Some(s);
                continue;
            }
        };

        if snp.mode().media_present == false.into() {
            info!("Device not physically present on {:?}. Skipping", handle);
            continue;
        }

        if snp.mode().state != NetworkState::INITIALIZED {
            info!("SNP not INITIALIZED, will start and initialize on {:?}", handle);

            match snp.start() {
                Ok(_) => info!("Start SUCCESS"),
                Err(e) => {
                    let s = e.status();
                    if s != Status::ALREADY_STARTED {
                        info!("Failed to start SNP on {:?}: {:?}", handle, s);
                        last_status = Some(s);
                        continue;
                    }
                }
            }

            info!("Try initialize");
            if let Err(e) = snp.initialize(0, 0) {
                let s = e.status();
                info!("Failed to initialize SNP on {:?}: {:?}", handle, s);
                last_status = Some(s);
                continue;
            }
        }

        match crate::dhcp::do_dhcp_dora(&mut snp) {
            Ok(ip) => {
                info!("SNP DHCP assigned IP {} on handle {:?}", ip, handle);
                return Ok(Status::SUCCESS);
            }
            Err(e) => {
                info!("SNP DHCP failed on handle {:?}: {:?}", handle, e);
                last_status = Some(e);
                continue;
            }
        }
    }

    info!("All SNP handles failed");
    Err(last_status.unwrap_or(Status::NOT_FOUND))
}
