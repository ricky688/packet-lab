use std::sync::{Arc, Mutex};
use std::time::Duration;

use mdns_sd::{AddrType, IfKind, ServiceDaemon, ServiceInfo};
use tokio::sync::broadcast::Receiver;
use tokio::sync::watch;
use tokio::time::{Instant, interval_at};
use tokio_util::sync::CancellationToken;

use crate::DEVICE_NAME;
use crate::utils::gen_mdns_name;

const INNER_NAME: &str = "MDnsServer";
const TICK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Visibility {
    Visible = 0,
    Invisible = 1,
    Temporarily = 2,
}

#[allow(dead_code)]
impl Visibility {
    pub fn from_raw_value(value: u64) -> Self {
        match value {
            0 => Visibility::Visible,
            1 => Visibility::Invisible,
            2 => Visibility::Temporarily,
            _ => unreachable!(),
        }
    }
}

pub struct MDnsServer {
    daemon: ServiceDaemon,
    connector: crate::connection::Connector,
    active_interfaces: Vec<String>,
    service_info: ServiceInfo,
    ble_receiver: Receiver<()>,
    visibility_sender: Arc<Mutex<watch::Sender<Visibility>>>,
    visibility_receiver: watch::Receiver<Visibility>,
}

impl MDnsServer {
    pub fn new(
        endpoint_id: [u8; 4],
        service_port: u16,
        endpoint_info: &str,
        ble_receiver: Receiver<()>,
        visibility_sender: Arc<Mutex<watch::Sender<Visibility>>>,
        visibility_receiver: watch::Receiver<Visibility>,
    ) -> Result<Self, anyhow::Error> {
        let service_info = Self::build_service(endpoint_id, service_port, endpoint_info)?;
        let connector = crate::connection::Connector::from_env()?;
        let daemon = ServiceDaemon::new()?;
        let mut active_interfaces = Vec::new();
        if let Some(interface) = connector.interface() {
            daemon.disable_interface(IfKind::All)?;
            if connector.is_bluetooth() {
                info!(
                    "{INNER_NAME}: Bluetooth PAN selected; using Nearby Bluetooth discovery without Wi-Fi LAN advertisement"
                );
            } else {
                daemon.enable_interface(IfKind::Name(interface.to_owned()))?;
                active_interfaces.push(interface.to_owned());
                info!("{INNER_NAME}: advertising only on selected local interface {interface}");
            }
        } else {
            let mut eligible = connector.eligible_lan_interfaces();
            eligible.sort();
            if !eligible.is_empty() {
                daemon.disable_interface(IfKind::All)?;
                for iface in &eligible {
                    daemon.enable_interface(IfKind::Name(iface.clone()))?;
                }
                info!(
                    "{INNER_NAME}: auto-selected physical LAN interfaces {:?} (excluding VPN/virtual)",
                    eligible
                );
                active_interfaces = eligible;
            }
        }

        Ok(Self {
            daemon,
            connector,
            active_interfaces,
            service_info,
            ble_receiver,
            visibility_sender,
            visibility_receiver,
        })
    }

    fn sync_lan_interfaces(
        daemon: &ServiceDaemon,
        connector: &crate::connection::Connector,
        active_interfaces: &mut Vec<String>,
    ) -> bool {
        if connector.interface().is_some() {
            return false;
        }
        let mut eligible = connector.eligible_lan_interfaces();
        eligible.sort();
        if eligible.is_empty() || eligible == *active_interfaces {
            return false;
        }
        let _ = daemon.disable_interface(IfKind::All);
        for iface in &eligible {
            let _ = daemon.enable_interface(IfKind::Name(iface.clone()));
        }
        info!(
            "{INNER_NAME}: updated physical LAN interfaces {:?} (excluding VPN/virtual)",
            eligible
        );
        *active_interfaces = eligible;
        true
    }

    pub async fn run(&mut self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        info!("{INNER_NAME}: service starting");
        let monitor = self.daemon.monitor()?;
        let ble_receiver = &mut self.ble_receiver;
        let mut visibility = *self.visibility_receiver.borrow();
        let mut interval = interval_at(Instant::now() + TICK_INTERVAL, TICK_INTERVAL);
        let mut resend_interval = interval_at(
            Instant::now() + Duration::from_secs(8),
            Duration::from_secs(8),
        );

        loop {
            tokio::select! {
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    break;
                }
                r = monitor.recv_async() => {
                    match r {
                        Ok(_) => continue,
                        Err(err) => return Err(err.into()),
                    }
                },
                _ = self.visibility_receiver.changed() => {
                    visibility = *self.visibility_receiver.borrow_and_update();

                    debug!("{INNER_NAME}: visibility changed: {visibility:?}");
                    if visibility == Visibility::Visible {
                        self.daemon.register(self.service_info.clone())?;
                    } else if visibility == Visibility::Invisible {
                        let receiver = self.daemon.unregister(self.service_info.get_fullname())?;
                        let _ = receiver.recv();
                    } else if visibility == Visibility::Temporarily {
                        self.daemon.register(self.service_info.clone())?;
                        interval.reset();
                    }
                }
                _ = ble_receiver.recv() => {
                    if visibility == Visibility::Invisible {
                        continue;
                    }

                    debug!("{INNER_NAME}: ble_receiver: got event");
                    if visibility == Visibility::Visible || visibility == Visibility::Temporarily {
                        // Android can sometime not see the mDNS service if the service
                        // was running BEFORE Android started the Discovery phase for QuickShare.
                        // So resend a broadcast if there's a android device sending.
                        self.daemon.register_resend(self.service_info.get_fullname())?;
                    } else {
                        self.daemon.register(self.service_info.clone())?;
                    }
                },
                _ = resend_interval.tick() => {
                    let interfaces_changed = Self::sync_lan_interfaces(
                        &self.daemon,
                        &self.connector,
                        &mut self.active_interfaces,
                    );
                    if visibility == Visibility::Visible || visibility == Visibility::Temporarily {
                        if interfaces_changed {
                            let _ = self.daemon.register(self.service_info.clone());
                        } else {
                            let _ = self.daemon.register_resend(self.service_info.get_fullname());
                        }
                    }
                }
                _ = interval.tick() => {
                    if visibility != Visibility::Temporarily {
                        continue;
                    }

                    let receiver = self.daemon.unregister(self.service_info.get_fullname())?;
                    let _ = receiver.recv();
                    let _ = self.visibility_sender.lock().unwrap().send(Visibility::Invisible);
                }
            }
        }

        // Unregister the mDNS service - we're shutting down
        let receiver = self.daemon.unregister(self.service_info.get_fullname())?;
        if let Ok(event) = receiver.recv() {
            info!("MDnsServer: service unregistered: {:?}", &event);
        }

        Ok(())
    }

    fn build_service(
        endpoint_id: [u8; 4],
        service_port: u16,
        endpoint_info: &str,
    ) -> Result<ServiceInfo, anyhow::Error> {
        // This `name` is going to be random every time RQS service restarts.
        // If that is not desired, derive host_name, etc. via some other means
        let name = gen_mdns_name(endpoint_id);
        let host_name = format!("{name}.local.");
        let device_name = DEVICE_NAME.read().unwrap().clone();
        info!("Broadcasting with: device_name={device_name}, host_name={name}");

        let properties = [("n", endpoint_info)];
        let si = ServiceInfo::new(
            "_FC9F5ED42C8A._tcp.local.",
            &name,
            &host_name,
            "",
            service_port,
            &properties[..],
        )?
        .enable_addr_auto(AddrType::V4);

        Ok(si)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_advertises_a_local_fully_qualified_hostname() {
        let endpoint = *b"TEST";
        let name = gen_mdns_name(endpoint);
        let info =
            crate::utils::gen_mdns_endpoint_info(crate::DeviceType::Laptop as u8, "Packet Lab");
        let service = MDnsServer::build_service(endpoint, 9300, &info).unwrap();
        assert_eq!(service.get_property_val_str("n"), Some(info.as_str()));
        assert_eq!(service.get_hostname(), format!("{name}.local."));
        assert_eq!(
            service.get_fullname(),
            format!("{name}._FC9F5ED42C8A._tcp.local.")
        );
        assert_eq!(service.get_port(), 9300);
    }
}
