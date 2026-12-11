//! mDNS/DNS-SD discovery and advertising
//!
//! Uses mdns-sd crate to:
//! - Advertise this device on the local network
//! - Discover other Cosmic Konnect devices

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use crate::config::DeviceType;
use crate::error::DaemonError;
use crate::AppState;

/// mDNS service type for Cosmic Konnect
const SERVICE_TYPE: &str = "_cosmic-konnect._tcp.local.";

/// Run the mDNS subsystem
pub async fn run(state: Arc<RwLock<AppState>>) -> Result<(), DaemonError> {
    info!("Starting mDNS subsystem...");

    // Check if mDNS is enabled
    {
        let state_guard = state.read().await;
        if !state_guard.config.mdns_enabled {
            info!("mDNS is disabled in configuration");
            return Ok(());
        }
    }

    // Create mDNS daemon
    let mdns = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            error!("Failed to create mDNS daemon: {}", e);
            return Err(DaemonError::Transport(format!("mDNS init failed: {}", e)));
        }
    };

    // Register our service
    let (device_id, device_name, device_type, tcp_port) = {
        let state_guard = state.read().await;
        (
            state_guard.config.identity.device_id.clone(),
            state_guard.config.identity.device_name.clone(),
            state_guard.config.identity.device_type,
            state_guard.config.tcp_port,
        )
    };

    // Build service info
    let hostname = format!("{}.local.", device_id.replace('_', "-"));
    let instance_name = format!("{}@{}", device_name, device_id);

    let mut properties = HashMap::new();
    properties.insert("id".to_string(), device_id.clone());
    properties.insert("name".to_string(), device_name.clone());
    properties.insert("type".to_string(), device_type.to_string());
    properties.insert("protocol".to_string(), "1".to_string());

    // Let mdns-sd fill in and track our addresses. It advertises every
    // interface's own address on that interface and follows network changes
    // (Wi-Fi reconnects, a hotspot coming up). A fixed list taken at startup
    // went stale as soon as the network changed, after which no query on the
    // changed interface was answered and the phone could not find us.
    let service_info = ServiceInfo::new(
        SERVICE_TYPE,
        &instance_name,
        &hostname,
        "",
        tcp_port,
        properties,
    )
    .map(ServiceInfo::enable_addr_auto);

    let service_info = match service_info {
        Ok(info) => info,
        Err(e) => {
            error!("Failed to create service info: {}", e);
            return Err(DaemonError::Transport(format!("Service info error: {}", e)));
        }
    };

    // Register service
    if let Err(e) = mdns.register(service_info) {
        error!("Failed to register mDNS service: {}", e);
        return Err(DaemonError::Transport(format!("mDNS register failed: {}", e)));
    }

    info!("mDNS service registered: {}", instance_name);

    // Browse for other services
    let receiver = match mdns.browse(SERVICE_TYPE) {
        Ok(r) => r,
        Err(e) => {
            error!("Failed to start mDNS browse: {}", e);
            return Err(DaemonError::Transport(format!("mDNS browse failed: {}", e)));
        }
    };

    info!("mDNS browsing for {}", SERVICE_TYPE);

    // Process events
    loop {
        match receiver.recv_timeout(Duration::from_secs(5)) {
            Ok(event) => {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        // Skip our own service
                        let found_id = info.get_property_val_str("id").unwrap_or_default();
                        if found_id == device_id {
                            continue;
                        }

                        let found_name = info.get_property_val_str("name")
                            .unwrap_or(info.get_fullname());
                        let found_type_str = info.get_property_val_str("type").unwrap_or("desktop");
                        let found_port = info.get_port();

                        // Parse device type
                        let found_type = match found_type_str {
                            "phone" => DeviceType::Phone,
                            "tablet" => DeviceType::Tablet,
                            "laptop" => DeviceType::Laptop,
                            "tv" => DeviceType::Tv,
                            _ => DeviceType::Desktop,
                        };

                        // Get addresses
                        let addresses: Vec<IpAddr> = info.get_addresses()
                            .iter()
                            .copied()
                            .collect();

                        if addresses.is_empty() {
                            debug!("Discovered {} but no addresses", found_name);
                            continue;
                        }

                        info!("mDNS discovered: {} ({}) at {:?}:{}",
                            found_name, found_id, addresses, found_port);

                        // Add to device manager
                        let state_guard = state.read().await;
                        state_guard.device_manager.device_discovered(
                            found_id.to_string(),
                            found_name.to_string(),
                            found_type,
                            addresses,
                            found_port,
                        ).await;
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        debug!("mDNS service removed: {}", fullname);
                    }
                    ServiceEvent::SearchStarted(_) => {
                        debug!("mDNS search started");
                    }
                    ServiceEvent::SearchStopped(_) => {
                        debug!("mDNS search stopped");
                    }
                    _ => {}
                }
            }
            Err(flume::RecvTimeoutError::Timeout) => {
                // Normal timeout, continue
            }
            Err(flume::RecvTimeoutError::Disconnected) => {
                warn!("mDNS receiver disconnected");
                break;
            }
        }

        // Check if we should continue
        let state_guard = state.read().await;
        if !state_guard.config.mdns_enabled {
            info!("mDNS disabled, stopping");
            break;
        }
    }

    // Shutdown
    if let Err(e) = mdns.shutdown() {
        warn!("mDNS shutdown error: {}", e);
    }

    info!("mDNS subsystem stopped");
    Ok(())
}
