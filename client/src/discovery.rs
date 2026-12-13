use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::thread;

use mdns_sd::{ServiceDaemon, ServiceEvent};

const SERVICE_TYPE: &str = "_pinnace._tcp.local.";

#[derive(Debug, Clone)]
pub struct DiscoveredHost {
    pub fullname: String,
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
}

impl DiscoveredHost {
    pub fn preferred_address(&self) -> Option<String> {
        let ip = self
            .addresses
            .iter()
            .find(|ip| ip.is_ipv4())
            .or_else(|| self.addresses.first())?;
        Some(match ip {
            IpAddr::V4(v4) => format!("{v4}:{}", self.port),
            IpAddr::V6(v6) => format!("[{v6}]:{}", self.port),
        })
    }
}

pub struct LanDiscovery {
    hosts: Arc<Mutex<Vec<DiscoveredHost>>>,
    _daemon: Option<ServiceDaemon>,
}

impl LanDiscovery {
    pub fn start() -> Self {
        let hosts = Arc::new(Mutex::new(Vec::new()));
        let daemon = match ServiceDaemon::new() {
            Ok(daemon) => {
                if let Ok(receiver) = daemon.browse(SERVICE_TYPE) {
                    let hosts_bg = Arc::clone(&hosts);
                    thread::spawn(move || {
                        let mut by_name: HashMap<String, DiscoveredHost> = HashMap::new();
                        while let Ok(event) = receiver.recv() {
                            match event {
                                ServiceEvent::ServiceResolved(info) => {
                                    let fullname = info.get_fullname().to_owned();
                                    let short_name = fullname
                                        .strip_suffix(&format!(".{SERVICE_TYPE}"))
                                        .unwrap_or(&fullname)
                                        .to_owned();
                                    let addresses: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
                                    if !addresses.is_empty() {
                                        by_name.insert(
                                            fullname.clone(),
                                            DiscoveredHost {
                                                fullname,
                                                name: short_name,
                                                addresses,
                                                port: info.get_port(),
                                            },
                                        );
                                        Self::publish(&hosts_bg, &by_name);
                                    }
                                }
                                ServiceEvent::ServiceRemoved(_, fullname) => {
                                    by_name.remove(&fullname);
                                    Self::publish(&hosts_bg, &by_name);
                                }
                                _ => {}
                            }
                        }
                    });
                }
                Some(daemon)
            }
            Err(e) => {
                tracing::warn!("mDNS LAN discovery unavailable: {e}");
                None
            }
        };

        Self { hosts, _daemon: daemon }
    }

    fn publish(hosts: &Arc<Mutex<Vec<DiscoveredHost>>>, map: &HashMap<String, DiscoveredHost>) {
        if let Ok(mut list) = hosts.lock() {
            let mut v: Vec<DiscoveredHost> = map.values().cloned().collect();
            v.sort_by(|a, b| a.name.cmp(&b.name));
            *list = v;
        }
    }

    pub fn list(&self) -> Vec<DiscoveredHost> {
        self.hosts.lock().map(|g| g.clone()).unwrap_or_default()
    }
}
