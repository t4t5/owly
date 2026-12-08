//! Each mode's setup and teardown on `mac80211_hwsim`, simulated radios
//! hearing each other (syncing over the air and passing IPv6 pings between
//! their `awdl0`s), a full end-to-end AirDrop transfer, three-radio mesh
//! convergence, `ff02::1%awdl0` multicast (native and with `unicast_groups`),
//! and an opt-in stability soak (`OWLY_HWSIM_SOAK_SECS`). Three radios,
//! each in a network namespace of its own so nothing touches the host's
//! Wi-Fi, routes or NetworkManager:
//!
//! - `owlyhwsim-ap`: an AP on channel 6 (`hostapd`) for shared mode, then
//!   torn down so it can join as the third node in the `triple` mesh test.
//! - `owlyhwsim-sta`: the station, `owlysta0`, which runs each mode in turn.
//! - `owlyhwsim-peer`: `owlypeer0`, a second node for pair, AirDrop, mesh,
//!   multicast, and soak tests.
//!
//! The interfaces are renamed so that `nmcli`, which talks to the host's
//! NetworkManager whatever the namespace, can't name a real one.
//!
//! Needs root, `iw`, `ip` and `ping`; shared mode also needs `hostapd`, and
//! is skipped without it. It loads and unloads the
//! `mac80211_hwsim` module, so it runs only when asked to (`just hwsim`):
//! with `OWLY_HWSIM=1`, and with the module not loaded already. Otherwise
//! it passes without doing anything. A mode the simulated card can't run
//! (an active monitor, on kernels whose hwsim has none) is skipped, saying
//! so.

use std::io::{BufRead, BufReader};
use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use owly_airdrop::driver::mdns::Mdns;
use owly_airdrop::driver::receiver::{Options, Receiver, ReceiverEvent};
use owly_airdrop::driver::sender::{Payload, Sender};
use owly_airdrop::driver::tls::Identity;
use owly_airdrop::proto::mdns::{BrowseEvent, Burst, RECEIVER_FLAGS, Service};
use owly_airdrop::proto::receiver::Config as ReceiverConfig;
use owly_airdrop::proto::sender::{Config as SenderConfig, Outcome};
use owly_radio::injection::{IBSS, Injection, MONITOR, Settings};
use owly_radio::quirks::Quirks;
use owly_radio::radio::{Backend, LinkState};
use owly_radio::rundir::RunDir;
use owly_radio::sys::{Ops, System};

const AP_NS: &str = "owlyhwsim-ap";
const STA_NS: &str = "owlyhwsim-sta";
const PEER_NS: &str = "owlyhwsim-peer";
const AP: &str = "owlyap9";
const STA: &str = "owlysta0";
const PEER: &str = "owlypeer0";
/// Which scenario a re-run of this test plays, inside a namespace.
const INNER: &str = "OWLY_HWSIM_INNER";
const TEST: &str = "modes_on_hwsim";
const AIRDROP_INSTANCE: &str = "a1b2c3d4e5f6";
const AIRDROP_RECEIVER_NAME: &str = "Hwsim Receiver";
const AIRDROP_PAYLOAD: &[u8] = b"hello over simulated AWDL\n";
const SOAK_SECS_ENV: &str = "OWLY_HWSIM_SOAK_SECS";

fn parse_soak_secs(val: Option<&str>) -> Option<u64> {
    val.and_then(|v| v.parse::<u64>().ok()).filter(|&n| n > 0)
}

fn soak_secs() -> Option<u64> {
    parse_soak_secs(std::env::var(SOAK_SECS_ENV).ok().as_deref())
}

fn sh(script: &str) -> bool {
    Command::new("sh")
        .args(["-ec", script])
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn modes_on_hwsim() {
    if let Ok(scenario) = std::env::var(INNER) {
        return inner(&scenario);
    }
    if std::env::var("OWLY_HWSIM").as_deref() != Ok("1") {
        eprintln!("skipped: set OWLY_HWSIM=1 and run as root (just hwsim)");
        return;
    }
    assert!(nix::unistd::geteuid().is_root(), "OWLY_HWSIM needs root");
    assert!(
        !Path::new("/sys/module/mac80211_hwsim").exists(),
        "mac80211_hwsim is loaded already; unload it first"
    );
    let hostapd = sh("command -v hostapd >/dev/null");

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display();
    let setup = format!(
        r#"
        modprobe mac80211_hwsim radios=3
        set -- $(for p in /sys/class/ieee80211/*; do
            [ "$(basename "$(readlink -f "$p/device/driver")")" = mac80211_hwsim ] && basename "$p"
        done)
        [ $# = 3 ]
        for ns in {AP_NS} {STA_NS} {PEER_NS}; do ip netns add $ns; done
        iw phy "$1" set netns name {AP_NS}
        iw phy "$2" set netns name {STA_NS}
        iw phy "$3" set netns name {PEER_NS}
        rename() {{
            ip netns exec "$1" sh -ec "
                ip link set lo up
                old=\$(ls /sys/class/net | grep -vx lo | head -1)
                ip link set \"\$old\" name $2
            "
        }}
        rename {AP_NS} owlyap9
        rename {STA_NS} {STA}
        rename {PEER_NS} {PEER}
        "#
    );
    let ok = sh(&setup);
    let mut results = Vec::new();
    let mut teardown_err: Option<&str> = None;
    if ok {
        if hostapd {
            let ap = sh(&format!(
                r#"ip netns exec {AP_NS} sh -ec '
                    printf "%s\n" interface={AP} driver=nl80211 ssid=owly-hwsim hw_mode=g channel=6 > {d}/hostapd.conf
                    hostapd -B -P {d}/hostapd.pid {d}/hostapd.conf > {d}/hostapd.log
                    ip addr add 10.99.0.1/24 dev {AP}
                '"#
            ));
            assert!(ap, "starting the AP failed");
        } else {
            eprintln!("shared mode skipped: no hostapd");
        }
        if hostapd {
            results.push(("shared", run_in(STA_NS, "shared")));
            // Tear down the AP so AP_NS can join multi-radio AWDL tests later.
            let ap_teardown_ok = sh(&format!(
                r#"if [ -f {d}/hostapd.pid ]; then
                    pid=$(cat {d}/hostapd.pid 2>/dev/null || true)
                    if [ -n "$pid" ]; then
                        kill "$pid" 2>/dev/null || true
                        i=0
                        while [ "$i" -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
                            sleep 0.1
                            i=$((i + 1))
                        done
                        if kill -0 "$pid" 2>/dev/null; then
                            kill -9 "$pid" 2>/dev/null || true
                            i=0
                            while [ "$i" -lt 10 ] && kill -0 "$pid" 2>/dev/null; do
                                sleep 0.1
                                i=$((i + 1))
                            done
                        fi
                    fi
                fi
                ip netns exec {AP_NS} sh -ec 'ip addr flush dev {AP} || true; ip link set {AP} down; iw dev {AP} set type managed'"#
            ));
            if !ap_teardown_ok {
                teardown_err = Some("AP teardown failed: could not return owlyap9 to managed mode");
            }
        }
        results.push(("exclusive", run_in(STA_NS, "exclusive")));
        results.push(("active-monitor", run_in(STA_NS, "active-monitor")));
        // Both ends at once.
        let a = spawn_in(STA_NS, "pair");
        let b = spawn_in(PEER_NS, "pair");
        results.push(("pair, station", wait(a)));
        results.push(("pair, peer", wait(b)));
        let a = spawn_in(STA_NS, "pair-active");
        let b = spawn_in(PEER_NS, "pair-active");
        results.push(("active-monitor pair, station", wait(a)));
        results.push(("active-monitor pair, peer", wait(b)));
        // Full AirDrop (mDNS + TLS /Discover + /Ask + /Upload) over AWDL.
        let rx = spawn_in(PEER_NS, "airdrop-receiver");
        let tx = spawn_in(STA_NS, "airdrop-sender");
        results.push(("airdrop, sender", wait(tx)));
        results.push(("airdrop, receiver", wait(rx)));
        // Three-radio multi-peer AWDL convergence.
        if teardown_err.is_none() {
            let n1 = spawn_in(STA_NS, "triple");
            let n2 = spawn_in(PEER_NS, "triple");
            let n3 = spawn_in(AP_NS, "triple");
            results.push(("triple, station", wait(n1)));
            results.push(("triple, peer", wait(n2)));
            results.push(("triple, third", wait(n3)));
        }
        // IPv6 all-nodes multicast (ff02::1%awdl0), native multicast and unicast_groups workaround.
        let a = spawn_in(STA_NS, "multicast");
        let b = spawn_in(PEER_NS, "multicast");
        results.push(("multicast, station", wait(a)));
        results.push(("multicast, peer", wait(b)));
        // A `unicast_groups` node suppresses group-addressed frames until a peer
        // announces itself, so the peer runs normal broadcast/multicast like an Apple device.
        let a = spawn_in(STA_NS, "multicast-unicast-groups");
        let b = spawn_in(PEER_NS, "multicast");
        results.push(("multicast-unicast-groups, station", wait(a)));
        results.push(("multicast-unicast-groups, peer", wait(b)));
        if soak_secs().is_some() {
            let a = spawn_in(STA_NS, "soak");
            let b = spawn_in(PEER_NS, "soak");
            results.push(("soak, station", wait(a)));
            results.push(("soak, peer", wait(b)));
        }
    }
    sh(&format!(
        "kill $(cat {d}/hostapd.pid 2>/dev/null) 2>/dev/null || true
         for ns in {STA_NS} {PEER_NS} {AP_NS}; do ip netns del $ns 2>/dev/null || true; done
         sleep 0.5
         modprobe -r mac80211_hwsim"
    ));
    assert!(ok, "setting up hwsim failed");
    let failed: Vec<String> = results
        .iter()
        .filter(|(_, (s, _))| !s.success())
        .map(|(n, (_, why))| format!("{n}:{why}"))
        .collect();
    assert!(
        failed.is_empty(),
        "failed on hwsim:\n{}{}",
        failed.join("\n"),
        teardown_err.map_or(String::new(), |e| format!("\n{e}"))
    );
    if let Some(err) = teardown_err {
        panic!("{err}");
    }
}

/// A scenario running in a namespace. Its stderr is passed on as it comes,
/// and its panic kept for the summary, where it can't scroll away.
struct Running {
    child: std::process::Child,
    panic: std::thread::JoinHandle<String>,
}

fn spawn_in(ns: &str, scenario: &str) -> Running {
    let mut child = Command::new("ip")
        .args(["netns", "exec", ns])
        .arg(std::env::current_exe().unwrap())
        .args([TEST, "--exact", "--nocapture"])
        .env(INNER, scenario)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let panic = std::thread::spawn(move || {
        let mut panic = String::new();
        let mut keep = 0;
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            eprintln!("{line}");
            if line.contains("panicked at") {
                keep = 8;
            }
            if keep > 0 && !line.starts_with("note:") {
                panic.push_str("\n    ");
                panic.push_str(&line);
                keep -= 1;
            }
        }
        panic
    });
    Running { child, panic }
}

fn run_in(ns: &str, scenario: &str) -> (ExitStatus, String) {
    wait(spawn_in(ns, scenario))
}

fn wait(mut r: Running) -> (ExitStatus, String) {
    let status = r.child.wait().unwrap();
    (status, r.panic.join().unwrap_or_default())
}

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The settings for this namespace's radio in one mode.
fn settings(station: &str, mode: &str, run: &Path) -> Settings {
    settings_with_unicast_groups(station, mode, run, false)
}

fn settings_with_unicast_groups(
    station: &str,
    mode: &str,
    run: &Path,
    unicast_groups: bool,
) -> Settings {
    let quirks = Quirks::parse(&format!(
        r#"
        [drivers.mac80211_hwsim]
        status = "tested"
        mode = "{mode}"
        channels = [6]
        unicast_groups = {unicast_groups}
        [drivers."*"]
        status = "untested"
        mode = "shared"
        "#
    ))
    .unwrap();
    Settings {
        station: Some(station.into()),
        allow_untested: false,
        // No NetworkManager in here to reconnect through.
        reconnect_after: Some(false),
        country: None,
        channels: None,
        aggregation: None,
        tx_rate: None,
        tx_amsdu: false,
        hostapd: PathBuf::from("/usr/bin/hostapd"),
        quirks,
        run_dir: RunDir::new(run),
    }
}

/// In a namespace: one scenario.
fn inner(scenario: &str) {
    let ops = System;
    let station = if ops.exists(STA) {
        STA
    } else if ops.exists(PEER) {
        PEER
    } else {
        AP
    };
    let run = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let played = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match scenario {
        "shared" => shared(&ops, station, run.path(), &rt),
        "exclusive" => exclusive(&ops, station, run.path(), &rt),
        "active-monitor" => active_monitor(&ops, station, run.path(), &rt),
        "pair" => pair(station, "exclusive", run.path(), &rt),
        "pair-active" => pair(station, "active-monitor", run.path(), &rt),
        "airdrop-receiver" => airdrop_receiver(station, run.path(), &rt),
        "airdrop-sender" => airdrop_sender(station, run.path(), &rt),
        "triple" => triple(station, run.path(), &rt),
        "multicast" => multicast(station, false, run.path(), &rt),
        "multicast-unicast-groups" => multicast(station, true, run.path(), &rt),
        "soak" => soak(station, run.path(), &rt),
        _ => panic!("no scenario {scenario}"),
    }));
    if let Err(panic) = played {
        // A scenario that failed half way left the radio as it was then:
        // give it back from the journal, as owlyd would on its next start,
        // so the next scenario starts from a station.
        let mut backend =
            Injection::new(Arc::new(System), settings(station, "exclusive", run.path()));
        if let Err(e) = rt.block_on(backend.recover()) {
            eprintln!("recovering after the failure: {e}");
        }
        std::panic::resume_unwind(panic);
    }
}

/// Associate, then bring shared mode up and down: Wi-Fi stays connected.
fn shared(ops: &System, sta: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    assert!(sh(&format!(
        "ip link set {sta} up
         iw dev {sta} connect owly-hwsim"
    )));
    wait_for("association", Duration::from_secs(10), || {
        ops.link_freq(sta) == Some(2437)
    });
    assert!(sh(&format!(
        "ip addr add 10.99.0.2/24 dev {sta}
         ip route add default via 10.99.0.1 dev {sta}"
    )));
    wait_for("the gateway", Duration::from_secs(10), || {
        ops.gateway_reachable(sta)
    });
    let sta_mac = ops.mac(sta).unwrap();

    let mut backend = Injection::new(Arc::new(System), settings(sta, "shared", run));
    let caps = backend.probe();
    assert_eq!(caps.missing, [], "{caps:?}");
    assert_eq!(caps.channel, Some(6));
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        // AWDL-2, NET-1: awdl0 on the station's MAC, with its EUI-64
        // link-local address and no DAD pending.
        assert_eq!(link.mac, sta_mac);
        assert_eq!(link.addr, sta_mac.link_local());
        assert_eq!(
            owly_radio::sys::link_local("awdl0"),
            Some((link.addr, false))
        );
        assert_eq!(ops.iface_type(MONITOR).as_deref(), Some("monitor"));
        assert_eq!(ops.mac(MONITOR), Some(sta_mac));
        // AWDL lives a while on it.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(*link.state.borrow(), LinkState::Up);
        backend.down().await.unwrap();
    });
    assert!(!ops.exists(MONITOR));
    assert!(!ops.exists("awdl0"));
    // Wi-Fi stayed connected throughout.
    assert_eq!(ops.link_freq(sta), Some(2437));
    assert!(ops.gateway_reachable(sta));
    let _ = sh(&format!("iw dev {sta} disconnect"));
}

/// The station taken down, an ad-hoc cell on AWDL's BSSID in its place.
fn exclusive(ops: &System, sta: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    let sta_mac = ops.mac(sta).unwrap();
    let mut backend = Injection::new(Arc::new(System), settings(sta, "exclusive", run));
    let caps = backend.probe();
    assert_eq!(caps.missing, [], "{caps:?}");
    assert!(caps.card.as_ref().unwrap().ibss, "{caps:?}");
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        assert_eq!(link.mac, sta_mac);
        assert_eq!(
            owly_radio::sys::link_local("awdl0"),
            Some((link.addr, false))
        );
        // The cell is joined on channel 6, on the station's MAC, beside it
        // or in its place.
        let cell = if ops.exists(IBSS) { IBSS } else { sta };
        assert_eq!(ops.iface_type(cell).as_deref(), Some("IBSS"));
        assert_eq!(ops.link_freq(cell), Some(2437));
        assert_eq!(ops.mac(cell), Some(sta_mac));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(*link.state.borrow(), LinkState::Up);
        backend.down().await.unwrap();
    });
    assert!(!ops.exists(MONITOR) && !ops.exists(IBSS) && !ops.exists("awdl0"));
    assert_eq!(ops.iface_type(sta).as_deref(), Some("managed"));
    assert!(std::fs::read_to_string(format!("/sys/class/net/{sta}/operstate")).is_ok());
}

/// The station a passive monitor, an active monitor in the cell's place.
fn active_monitor(ops: &System, sta: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    let mut backend = Injection::new(Arc::new(System), settings(sta, "active-monitor", run));
    let caps = backend.probe();
    if !caps.card.as_ref().is_some_and(|c| c.active_monitor) {
        eprintln!("active-monitor mode skipped: this kernel's hwsim has no active monitor");
        return;
    }
    assert_eq!(caps.missing, [], "{caps:?}");
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        assert_eq!(ops.iface_type(sta).as_deref(), Some("monitor"));
        // hwsim on kernel 7.2 reports no channel for a monitor beside a
        // monitor. Where the kernel says, it's 6; the pair-active scenario
        // shows it by hearing the peer there.
        let freq = ops.link_freq(MONITOR).or_else(|| ops.link_freq(sta));
        assert!(matches!(freq, None | Some(2437)), "on {freq:?} MHz");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(*link.state.borrow(), LinkState::Up);
        backend.down().await.unwrap();
    });
    assert!(!ops.exists(MONITOR));
    assert_eq!(ops.iface_type(sta).as_deref(), Some("managed"));
}

/// Two nodes on channel 6, exclusive or with active monitors: each
/// injects, and the other captures it and adds it as a peer. With owly-awdl, each then pings the other's
/// `awdl0` over the simulated air, which takes the two nodes in sync.
fn pair(sta: &str, mode: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    let mut backend = Injection::new(Arc::new(System), settings(sta, mode, run));
    if mode == "active-monitor" && !backend.probe().card.is_some_and(|c| c.active_monitor) {
        eprintln!("active-monitor pair skipped: this kernel's hwsim has no active monitor");
        return;
    }
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        let mut peers = link.peers.clone();
        let heard =
            tokio::time::timeout(Duration::from_secs(30), peers.wait_for(|p| !p.is_empty()))
                .await
                .ok()
                .and_then(|r| r.ok().map(|p| p[0].mac));
        let pinged = match heard {
            Some(mac) => {
                let peer = mac.link_local();
                let ping = format!("ping -6 -c 10 -i 0.3 -W 3 {peer}%awdl0");
                Some(
                    tokio::task::spawn_blocking(move || sh(&ping))
                        .await
                        .unwrap(),
                )
            }
            _ => None,
        };
        // Give the other end time to hear us too before leaving.
        tokio::time::sleep(Duration::from_secs(5)).await;
        backend.down().await.unwrap();
        assert!(heard.is_some(), "{sta} heard no AWDL peer in 30 s");
        assert_ne!(
            pinged,
            Some(false),
            "{sta} couldn't ping its peer over AWDL"
        );
    });
}

/// Receives one AirDrop file over mDNS + TLS on simulated AWDL (`awdl0`).
fn airdrop_receiver(sta: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dest = tempfile::tempdir().unwrap();
    let mut backend = Injection::new(Arc::new(System), settings(sta, "exclusive", run));
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        // What fails while the radio is up is kept, naming the step, and
        // reported once the radio is down again.
        let received = async {
            let identity = Identity::generate()
                .map_err(|e| format!("{sta} couldn't make a TLS identity: {e}"))?;
            let options = Options::new(
                ReceiverConfig::new(AIRDROP_RECEIVER_NAME),
                dest.path().to_path_buf(),
            );
            let addr = SocketAddrV6::new(link.addr, 0, 0, link.index);
            let (receiver, mut events) = Receiver::bind(addr, &identity, options)
                .await
                .map_err(|e| format!("{sta} couldn't bind the AirDrop receiver: {e}"))?;
            let port = receiver
                .local_addr()
                .map_err(|e| format!("{sta} AirDrop receiver has no address: {e}"))?
                .port();
            tokio::spawn(receiver.run());

            let burst = link.announce.map(|a| Burst {
                count: a.count,
                interval: a.interval,
                pause: a.pause,
            });
            let reg = Mdns::new(link.index)
                .with_burst(burst)
                .register(Service {
                    instance: AIRDROP_INSTANCE.into(),
                    host: "hwsim-rx".into(),
                    port,
                    addr: link.addr,
                    flags: RECEIVER_FLAGS,
                })
                .await
                .map_err(|e| format!("{sta} couldn't register the AirDrop service: {e}"))?;

            let received = tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    match events.recv().await {
                        Some(ReceiverEvent::Request(req)) => req.accept(),
                        Some(ReceiverEvent::Received { paths, .. }) => {
                            let [path] = paths.as_slice() else {
                                return Err(format!("{sta} received {paths:?}, not one file"));
                            };
                            return match std::fs::read(path) {
                                Ok(data) if data == AIRDROP_PAYLOAD => Ok(()),
                                Ok(data) => Err(format!(
                                    "{sta} received {} bytes that aren't the payload",
                                    data.len()
                                )),
                                Err(e) => Err(format!("{sta} couldn't read {path:?}: {e}")),
                            };
                        }
                        Some(ReceiverEvent::Failed { reason, .. }) => {
                            return Err(format!("{sta} AirDrop receiver failed: {reason}"));
                        }
                        Some(
                            ReceiverEvent::Discovered { .. }
                            | ReceiverEvent::Withdrawn { .. }
                            | ReceiverEvent::Urls { .. },
                        ) => {}
                        None => {
                            return Err(format!("{sta} AirDrop receiver event channel closed"));
                        }
                    }
                }
            })
            .await
            .unwrap_or_else(|_| {
                Err(format!(
                    "{sta} timed out waiting for AirDrop upload over hwsim"
                ))
            });

            // Keep the socket alive briefly so the sender reads the final HTTP 200.
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(reg);
            drop(events);
            received
        }
        .await;
        backend.down().await.unwrap();
        if let Err(why) = received {
            panic!("{why}");
        }
    });
}

/// Discovers the AirDrop receiver over mDNS on `awdl0`, `/Discover`s it, and uploads a file.
fn airdrop_sender(sta: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let src = tempfile::tempdir().unwrap();
    let file_path = src.path().join("hello.txt");
    std::fs::write(&file_path, AIRDROP_PAYLOAD).unwrap();

    let mut backend = Injection::new(Arc::new(System), settings(sta, "exclusive", run));
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        // What fails while the radio is up is kept, naming the step, and
        // reported once the radio is down again.
        let sent = async {
            let mut peers = link.peers.clone();
            let heard =
                tokio::time::timeout(Duration::from_secs(30), peers.wait_for(|p| !p.is_empty()))
                    .await
                    .is_ok_and(|r| r.is_ok());
            if !heard {
                return Err(format!("{sta} heard no AWDL peer in 30 s"));
            }
            let mut browse = Mdns::new(link.index)
                .browse()
                .await
                .map_err(|e| format!("{sta} couldn't browse mDNS on awdl0: {e}"))?;
            let found = tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    match browse.events.recv().await {
                        Some(BrowseEvent::Found(svc)) if svc.instance == AIRDROP_INSTANCE => {
                            return Some(svc);
                        }
                        Some(_) => {}
                        None => return None,
                    }
                }
            })
            .await
            .ok()
            .flatten();
            drop(browse);
            let svc = found.ok_or_else(|| {
                format!("{sta} never found mDNS AirDrop service {AIRDROP_INSTANCE} in 30 s")
            })?;
            let target = SocketAddrV6::new(svc.addr, svc.port, 0, link.index);
            let sender = Sender::new(SenderConfig::new("Hwsim Sender", "f6e5d4c3b2a1"))
                .map_err(|e| format!("{sta} couldn't make an AirDrop sender: {e}"))?;
            let disc = sender
                .discover(target)
                .await
                .map_err(|e| format!("{sta} AirDrop /Discover failed: {e}"))?;
            let outcome = sender
                .send(target, &Payload::Files(vec![file_path]), svc.flags, None)
                .await
                .map_err(|e| format!("{sta} AirDrop send failed: {e}"))?;
            Ok((disc, outcome))
        }
        .await;

        backend.down().await.unwrap();
        let (disc, outcome) = sent.unwrap_or_else(|why| panic!("{why}"));
        let disc = disc.expect("AirDrop /Discover returned None");
        assert_eq!(disc.computer_name, AIRDROP_RECEIVER_NAME);
        assert_eq!(outcome, Outcome::Delivered);
    });
}

/// Three AWDL nodes simultaneously: each discovers both peers and pings both over `awdl0`.
fn triple(sta: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    let mut backend = Injection::new(Arc::new(System), settings(sta, "exclusive", run));
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        let mut peers = link.peers.clone();
        let found = tokio::time::timeout(Duration::from_secs(30), peers.wait_for(|p| p.len() >= 2))
            .await
            .ok()
            .and_then(|r| {
                r.ok()
                    .map(|list| list.iter().map(|info| info.mac).collect::<Vec<_>>())
            });
        let mut pings = Vec::new();
        if let Some(macs) = &found {
            for &mac in macs {
                let peer = mac.link_local();
                let ping = format!("ping -6 -c 5 -i 0.3 -W 3 {peer}%awdl0");
                let ok = tokio::task::spawn_blocking(move || sh(&ping))
                    .await
                    .unwrap();
                pings.push((mac, ok));
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        backend.down().await.unwrap();
        let macs = found.unwrap_or_else(|| panic!("{sta} heard fewer than 2 AWDL peers in 30 s"));
        assert!(macs.len() >= 2, "{sta} expected 2+ peers, got {macs:?}");
        for (mac, ok) in pings {
            assert!(ok, "{sta} couldn't ping peer {mac} over 3-node AWDL");
        }
    });
}

/// Opt-in sustained stability soak (`OWLY_HWSIM_SOAK_SECS`): verifies link and peer retention.
fn soak(sta: &str, run: &Path, rt: &tokio::runtime::Runtime) {
    let Some(secs) = soak_secs() else {
        panic!("{SOAK_SECS_ENV} must be a positive integer");
    };
    let mut backend = Injection::new(Arc::new(System), settings(sta, "exclusive", run));
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        let mut peers = link.peers.clone();
        let heard =
            tokio::time::timeout(Duration::from_secs(30), peers.wait_for(|p| !p.is_empty()))
                .await
                .is_ok_and(|r| r.is_ok());
        let mut failure: Option<String> = if heard {
            None
        } else {
            Some(format!("{sta} heard no AWDL peer in 30 s"))
        };
        if failure.is_none() {
            let start = Instant::now();
            let mut last_ping = Instant::now() - Duration::from_secs(10);
            while start.elapsed() < Duration::from_secs(secs) {
                if *link.state.borrow() != LinkState::Up {
                    failure = Some(format!("{sta} AWDL link left Up state during soak"));
                    break;
                }
                let peer = link.peers.borrow().first().map(|p| p.mac);
                let Some(mac) = peer else {
                    failure = Some(format!("{sta} lost its AWDL peer during soak"));
                    break;
                };
                if last_ping.elapsed() >= Duration::from_secs(10) {
                    let addr = mac.link_local();
                    let ping = format!("ping -6 -c 3 -i 0.3 -W 3 {addr}%awdl0");
                    let ok = tokio::task::spawn_blocking(move || sh(&ping))
                        .await
                        .unwrap();
                    if !ok {
                        failure = Some(format!("{sta} ping to {mac} failed during soak"));
                        break;
                    }
                    last_ping = Instant::now();
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        backend.down().await.unwrap();
        if let Some(msg) = failure {
            panic!("{msg}");
        }
    });
}

/// Verifies IPv6 all-nodes multicast (`ff02::1%awdl0`) delivery over simulated air,
/// both natively (`unicast_groups = false`) and via per-peer unicast fanout
/// (`unicast_groups = true`), asserting a reply from the remote peer's link-local IP.
fn multicast(sta: &str, unicast_groups: bool, run: &Path, rt: &tokio::runtime::Runtime) {
    let mut backend = Injection::new(
        Arc::new(System),
        settings_with_unicast_groups(sta, "exclusive", run, unicast_groups),
    );
    rt.block_on(async {
        let link = backend.up().await.unwrap();
        let mut peers = link.peers.clone();
        let heard =
            tokio::time::timeout(Duration::from_secs(30), peers.wait_for(|p| !p.is_empty()))
                .await
                .ok()
                .and_then(|r| r.ok().map(|p| p[0].mac));
        let reply = match heard {
            Some(mac) => {
                let peer_ip = mac.link_local().to_string();
                let out = tokio::task::spawn_blocking(move || {
                    Command::new("ping")
                        .args(["-6", "-c", "5", "-i", "0.3", "-W", "3", "ff02::1%awdl0"])
                        .output()
                })
                .await
                .unwrap();
                match out {
                    Ok(o) => {
                        let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
                        let saw_peer = stdout.contains(&peer_ip);
                        Ok((saw_peer, peer_ip, stdout))
                    }
                    Err(e) => Err(format!("spawning ping failed: {e}")),
                }
            }
            None => Err(format!("{sta} heard no AWDL peer in 30 s")),
        };
        tokio::time::sleep(Duration::from_secs(5)).await;
        backend.down().await.unwrap();
        match reply {
            Ok((true, _, _)) => {}
            Ok((false, peer_ip, stdout)) => panic!(
                "{sta} (unicast_groups={unicast_groups}) saw no multicast echo reply from {peer_ip}:\n{stdout}"
            ),
            Err(msg) => panic!("{msg}"),
        }
    });
}

#[test]
fn parses_soak_secs_env() {
    assert_eq!(parse_soak_secs(None), None);
    assert_eq!(parse_soak_secs(Some("")), None);
    assert_eq!(parse_soak_secs(Some("0")), None);
    assert_eq!(parse_soak_secs(Some("-5")), None);
    assert_eq!(parse_soak_secs(Some("abc")), None);
    assert_eq!(parse_soak_secs(Some("45")), Some(45));
}
