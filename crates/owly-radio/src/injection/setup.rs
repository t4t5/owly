//! Each mode's setup, up to starting AWDL: blocking steps on [`Ops`], each
//! recorded in the journal before it's made. A setup that fails undoes
//! itself from the journal.

use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use owly_awdl::{Channel, Presence, RadioConstraints};

use crate::radio::{Announce, Error, MacAddr};

use super::{AP, GO, IBSS, MONITOR, Settings};
use crate::journal::{Journal, Step};
use crate::nl80211::{IfType, Kind};
use crate::probe::{self, Station, social_channel};
use crate::quirks::Mode;
use crate::rtw88;
use crate::rundir::Process;
use crate::sys::{IBSS_OWN_BSSID, Ops};

/// How long the radio is handed nothing once it's full, where the quirks
/// ask (`tx_purge`): a little longer than the 500 ms rtw88 takes to free
/// the frames it holds.
const TX_PURGE_US: u64 = 560_000;

/// What a setup leaves for AWDL.
pub(crate) struct Prepared {
    pub mode: Mode,
    /// What to start owly-awdl with.
    pub awdl: owly_awdl::Config,
    pub announce: Announce,
    /// The hidden AP's hostapd, when the mode runs one.
    pub hostapd: Option<Child>,
    /// The ad-hoc cell and how often to rejoin it, when the driver's
    /// `ibss_rejoin_secs` asks for that.
    pub rejoin: Option<(Cell, Duration)>,
    /// The station a concurrent session runs beside.
    pub beside: Option<Beside>,
}

/// An ad-hoc cell as it was joined, so that a rejoin joins the same one.
#[derive(Debug, Clone)]
pub(crate) struct Cell {
    pub iface: String,
    pub freq: u32,
    pub bssid: MacAddr,
    pub ht40: bool,
}

/// The connected station a concurrent session runs beside, and its AP's
/// frequency: the session ends if it leaves it.
pub(crate) struct Beside {
    pub station: String,
    pub freq: u32,
}

/// Sets the radio up in the station's mode. Undoes what it did if a step
/// fails.
pub(crate) fn prepare(
    ops: &dyn Ops,
    settings: &Settings,
    journal: &mut Journal,
) -> Result<Prepared, Error> {
    let station = probe::find_station(ops, settings).map_err(|m| Error::no_radio(m.say))?;
    let mut s = Setup {
        ops,
        settings,
        journal,
        station,
    };
    let result = match s.station.quirk.mode {
        Mode::Shared => s.shared(),
        Mode::Exclusive | Mode::ActiveMonitor => s.exclusive(),
        Mode::Concurrent => s.concurrent(),
    };
    result.inspect_err(|_| {
        if let Err(stuck) = s.journal.undo(ops) {
            tracing::error!("{stuck}");
        }
    })
}

struct Setup<'a> {
    ops: &'a dyn Ops,
    settings: &'a Settings,
    journal: &'a mut Journal,
    station: Station,
}

impl Setup<'_> {
    fn record(&mut self, step: Step) -> Result<(), Error> {
        self.journal.record(step).map_err(|e| {
            Error::no_radio(format!(
                "Can't record the radio's changes in {}: {e}",
                self.settings.run_dir.path().display()
            ))
        })
    }

    fn station_mac(&self) -> Result<MacAddr, Error> {
        self.ops
            .mac(&self.station.name)
            .ok_or_else(|| Error::no_radio(format!("{} has no MAC address.", self.station.name)))
    }

    /// Shared mode: AWDL on the AP's channel, with the station left
    /// associated. A monitor interface carries the station's MAC, and the
    /// station ACKs the phone's unicast.
    fn shared(&mut self) -> Result<Prepared, Error> {
        let name = self.station.name.clone();
        let freq = self.connected_freq().ok_or_else(|| {
            Error::not_now(
                "Wi-Fi isn't connected (or isn't passing traffic), and AirDrop shares its channel. Connect to Wi-Fi and try again.",
            )
        })?;
        let channel =
            social_channel(freq).ok_or_else(|| Error::not_now(probe::wrong_channel(freq)))?;
        let sta_mac = self.station_mac()?;

        if self
            .settings
            .reconnect_after
            .unwrap_or(self.station.quirk.reconnect_after_monitor)
        {
            self.record(Step::Reconnect {
                station: name.clone(),
            })?;
        }
        // Before the monitor, so teardown deletes the monitor first and
        // then gives power management back.
        self.mt76()?;
        // On the station's MAC, the address the phone sends to.
        self.monitor(Kind::Monitor { active: false }, sta_mac)?;
        tracing::info!(
            station = %name, driver = %self.station.driver, channel,
            "shared mode on {name} ({freq} MHz)"
        );
        let radio = RadioConstraints {
            channel: Channel(channel),
            presence: Presence::Share,
        };
        Ok(self.finish(Mode::Shared, radio, sta_mac, Announce::SHARED, None))
    }

    /// The frequency of the station's AP once it's associated and its
    /// gateway answers. Wi-Fi takes a few seconds after a driver reload to
    /// associate and get an address; don't judge a link that's still coming
    /// up.
    fn connected_freq(&self) -> Option<u32> {
        let name = &self.station.name;
        for _ in 0..15 {
            if let Some(freq) = self.ops.link_freq(name)
                && self.ops.gateway_reachable(name)
            {
                return Some(freq);
            }
            self.ops.sleep(Duration::from_secs(1));
        }
        None
    }

    /// Concurrent mode: the station left associated wherever it is, and
    /// a P2P group owner on a social channel beside it, on a random local
    /// MAC that the monitor and AWDL carry too. The GO ACKs the phone's
    /// unicast. Nothing falls back to taking Wi-Fi down.
    fn concurrent(&mut self) -> Result<Prepared, Error> {
        let ops = self.ops;
        let name = self.station.name.clone();
        let freqs = self.station.tx_channels(self.settings);
        if freqs.is_empty() {
            return Err(no_channels());
        }
        let station_freq = self.connected_freq().ok_or_else(|| {
            Error::not_now(
                "Wi-Fi isn't connected (or isn't passing traffic), and this card's AirDrop runs beside it. Connect to Wi-Fi and try again.",
            )
        })?;
        let mac = random_local_mac()
            .map_err(|e| Error::no_radio(format!("Couldn't pick a MAC address: {e}")))?;

        if ops.exists(GO) {
            let _ = ops.del_iface(GO);
        }
        self.record(Step::Interface { name: GO.into() })?;
        if let Err(e) = ops.add_iface(&self.station.phy, GO, Kind::P2pGo) {
            let _ = self.journal.discard_last();
            return Err(Error::no_radio(format!(
                "Couldn't add a P2P group owner to {}: {e}",
                self.station.phy
            )));
        }
        ops.set_managed(GO, false);
        // IP runs on awdl0, as on exclusive mode's cell.
        let _ = ops.sysctl(&format!("net/ipv6/conf/{GO}/disable_ipv6"), "1");
        ops.set_mac(GO, mac)
            .and_then(|()| ops.set_up(GO, true))
            .map_err(|e| Error::no_radio(format!("Couldn't bring up {GO}: {e}")))?;
        let freq = freqs
            .iter()
            .copied()
            .find(|&f| match ops.start_go(GO, f, mac) {
                Ok(()) => true,
                Err(e) => {
                    tracing::info!("no P2P group owner on {f} MHz: {e}");
                    false
                }
            })
            .ok_or_else(|| {
                Error::no_radio("Couldn't start the P2P group owner on any of AirDrop's channels.")
            })?;
        self.monitor(Kind::Monitor { active: false }, mac)?;
        let channel = social_channel(freq).expect("a social channel");
        tracing::info!(
            station = %name, driver = %self.station.driver, channel,
            "P2P group owner on channel {channel}, beside {name} on {station_freq} MHz"
        );
        let radio = RadioConstraints {
            channel: Channel(channel),
            presence: Presence::Fixed,
        };
        let mut prepared = self.finish(Mode::Concurrent, radio, mac, Announce::FIXED, None);
        prepared.beside = Some(Beside {
            station: name,
            freq: station_freq,
        });
        Ok(prepared)
    }

    /// Exclusive and active-monitor modes: the station off the air, and
    /// AWDL alone on one channel the card may transmit on.
    fn exclusive(&mut self) -> Result<Prepared, Error> {
        let ops = self.ops;
        let name = self.station.name.clone();
        let mode = self.station.quirk.mode;
        let sta_mac = self.station_mac()?;
        // Without a regulatory domain to ask for, the channels the card may
        // use are known now: don't take Wi-Fi down for none.
        if self.settings.country.is_none() && self.station.tx_channels(self.settings).is_empty() {
            return Err(no_channels());
        }
        // Without one in radio.toml, the country the kernel has from the AP:
        // it forgets it once the station is down, and the world's domain
        // left in its place allows no cell on 5 GHz.
        let country = self.settings.country.clone().or_else(|| {
            ops.regdom()
                .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
        });

        // What to reconnect to afterwards; it has to be read while
        // connected. NetworkManager has to let go of the station, or it
        // brings it straight back.
        let connection = ops.nm_connection(&name);
        self.record(Step::Station {
            station: name.clone(),
            connection,
        })?;
        ops.set_managed(&name, false);
        ops.set_up(&name, false)
            .map_err(|e| Error::no_radio(format!("Couldn't take {name} down: {e}")))?;
        // Before the interfaces, so teardown gives power management back
        // once they're gone.
        self.mt76()?;

        self.regdom(country)?;
        let freqs = self.station.tx_channels(self.settings);
        if freqs.is_empty() {
            return Err(no_channels());
        }

        let mut hostapd = None;
        let mut rejoin = None;
        let freq = if mode == Mode::ActiveMonitor {
            self.active_monitor(sta_mac, &freqs)?
        } else {
            let freq = if self.station.has(IfType::Adhoc) {
                let cell = self.ibss_cell(sta_mac, &freqs)?;
                let freq = cell.freq;
                rejoin = self
                    .station
                    .quirk
                    .ibss_rejoin_secs
                    .map(|s| (cell, Duration::from_secs(s)));
                freq
            } else {
                let (freq, child) = self.ap_cell(sta_mac, &freqs)?;
                hostapd = Some(child);
                freq
            };
            self.monitor(Kind::Monitor { active: false }, sta_mac)?;
            freq
        };
        self.rtw88()?;
        let channel = social_channel(freq).expect("a social channel");
        tracing::info!(
            station = %name, driver = %self.station.driver, channel,
            "{mode} mode on channel {channel}"
        );
        // Our one channel in every slot, which is where we are, rather than
        // only the slots the phone gives it, which move while the phone
        // makes room for us.
        let radio = RadioConstraints {
            channel: Channel(channel),
            presence: Presence::Fixed,
        };
        let mut prepared = self.finish(mode, radio, sta_mac, Announce::FIXED, hostapd);
        prepared.rejoin = rejoin;
        Ok(prepared)
    }

    /// AWDL on `radio`, on the station's MAC (AWDL-2), named after the
    /// host, with Block Ack, rate and A-MSDUs as radio.toml and the
    /// driver's quirks say. Unicast goes without ACKs on a fixed radio, as
    /// legacy sent it (patch `owl-05`), unless the driver's
    /// `tx_noack` says otherwise.
    fn finish(
        &self,
        mode: Mode,
        radio: RadioConstraints,
        addr: MacAddr,
        announce: Announce,
        hostapd: Option<Child>,
    ) -> Prepared {
        let name = self
            .ops
            .read(Path::new("/proc/sys/kernel/hostname"))
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "owly".into());
        let mut awdl = owly_awdl::Config::new(addr, &name, radio);
        if let Some(rate) = self.settings.tx_rate {
            awdl.rate = rate;
        }
        awdl.accept_addba = self
            .settings
            .aggregation
            .unwrap_or(self.station.quirk.rx_ampdu);
        if let Some(no_ack) = self.station.quirk.tx_noack {
            awdl.no_ack = no_ack;
        }
        awdl.amsdu = self.settings.tx_amsdu;
        awdl.unicast_groups = self.station.quirk.unicast_groups;
        awdl.pace = self.station.quirk.tx_pace;
        if self.station.quirk.tx_purge {
            awdl.full_pause_us = TX_PURGE_US;
        }
        Prepared {
            mode,
            awdl,
            announce,
            hostapd,
            rejoin: None,
            beside: None,
        }
    }

    /// Adds the monitor interface AWDL injects through.
    fn monitor(&mut self, kind: Kind, mac: MacAddr) -> Result<(), Error> {
        let ops = self.ops;
        if ops.exists(MONITOR) {
            let _ = ops.del_iface(MONITOR);
        }
        self.record(Step::Interface {
            name: MONITOR.into(),
        })?;
        if let Err(e) = ops.add_iface(&self.station.phy, MONITOR, kind) {
            // Not there, so undoing mustn't take it for one that vanished
            // and reconnect the station.
            let _ = self.journal.discard_last();
            return Err(Error::no_radio(format!(
                "Couldn't add a monitor interface to {}: {e}",
                self.station.name
            )));
        }
        ops.set_managed(MONITOR, false);
        ops.set_mac(MONITOR, mac)
            .and_then(|()| ops.set_up(MONITOR, true))
            .map_err(|e| Error::no_radio(format!("Couldn't bring up the monitor interface: {e}")))
    }

    /// mt76's runtime power management off for the session, where the
    /// quirks ask.
    fn mt76(&mut self) -> Result<(), Error> {
        if !self.station.quirk.mt76_pm_off {
            return Ok(());
        }
        let ops = self.ops;
        let dir = ops.mt76_dir(&self.station.phy);
        let runtime_pm = ops.read(&dir.join("runtime-pm"));
        let deep_sleep = ops.read(&dir.join("deep-sleep"));
        let (Some(runtime_pm), Some(deep_sleep)) = (runtime_pm, deep_sleep) else {
            tracing::warn!("can't read mt76's power management in {}", dir.display());
            return Ok(());
        };
        self.record(Step::Mt76 {
            dir: dir.clone(),
            runtime_pm,
            deep_sleep,
        })?;
        let _ = ops.write(&dir.join("runtime-pm"), "0");
        let _ = ops.write(&dir.join("deep-sleep"), "0");
        Ok(())
    }

    /// On an rtw88 card the session has to itself, where the quirks ask:
    /// radio.toml's data rate, which the driver takes no other way, and a
    /// retry limit (see [`crate::rtw88`]). After the interfaces are up, so that
    /// teardown puts both back before they go.
    fn rtw88(&mut self) -> Result<(), Error> {
        let ops = self.ops;
        let quirk = &self.station.quirk;
        let rate = (self.settings.tx_rate)
            .filter(|_| quirk.rtw88_fix_rate)
            .and_then(rtw88::rate_code);
        let tries = quirk.rtw88_retry_limit;
        if !self.station.driver.starts_with("rtw88") || (rate.is_none() && tries.is_none()) {
            return Ok(());
        }
        let dir = ops.rtw88_dir(&self.station.phy);
        if ops.read(&dir.join("fix_rate")).is_none() {
            tracing::warn!(
                "rtw88 has no debugfs in {}: its rate and retries stay the driver's own",
                dir.display()
            );
            return Ok(());
        }
        // Not changed unless it can be put back.
        let retry_limit = tries.and_then(|_| rtw88::retry_limit(ops, &dir));
        self.record(Step::Rtw88 {
            dir: dir.clone(),
            retry_limit: retry_limit.clone(),
        })?;
        if let Some(code) = rate {
            let _ = ops.write(&dir.join("fix_rate"), &code.to_string());
        }
        if let (Some(tries), Some(_)) = (tries, retry_limit) {
            rtw88::set_retry_limit(ops, &dir, &rtw88::tries(tries));
        }
        Ok(())
    }

    /// Asks for `country`'s regulatory domain and waits for the kernel to
    /// apply it, then reads the channels it allows. A driver that manages
    /// its own (Intel's LAR) ignores the request, so it isn't made.
    fn regdom(&mut self, country: Option<String>) -> Result<(), Error> {
        let Some(country) = country else {
            return Ok(());
        };
        let ops = self.ops;
        let self_managed = self
            .station
            .wiphy
            .as_ref()
            .is_some_and(|w| w.self_managed_reg);
        let current = ops.regdom();
        if self_managed || current.as_deref() == Some(country.as_str()) {
            return Ok(());
        }
        self.record(Step::Regdom {
            alpha2: current.unwrap_or_else(|| "00".into()),
        })?;
        ops.set_regdom(&country).map_err(|e| {
            Error::no_radio(format!(
                "Couldn't set the regulatory domain to {country}: {e}"
            ))
        })?;
        let end = Instant::now() + Duration::from_secs(5);
        while ops.regdom().as_deref() != Some(country.as_str()) {
            if Instant::now() >= end {
                tracing::warn!("the kernel didn't apply regulatory domain {country} in 5 s");
                break;
            }
            ops.sleep(Duration::from_millis(100));
        }
        self.station.wiphy = ops.wiphy(&self.station.phy);
        Ok(())
    }

    /// An ad-hoc cell on AWDL's BSSID in the station's place. Joining that
    /// "IBSS" gives the firmware an address to ACK for and a BSSID filter
    /// that passes AWDL, and mac80211 a station entry per peer, so unicast
    /// is sent, retried and ACKed the ordinary way; a monitor alone on the
    /// AX201 never sees an ACK. The cell is HT, since an iPhone sends its
    /// unicast at HT rates, which a non-HT cell neither receives nor ACKs.
    /// Cards that refuse an ad-hoc interface beside the station, even down
    /// (some AX211s), get the station itself made the cell. A driver that
    /// beacons more often than the cell asks gets the cell on a BSSID of its
    /// own, and one that's to hear 40 MHz frames a cell that wide where one
    /// starts, as the quirks say.
    fn ibss_cell(&mut self, mac: MacAddr, freqs: &[u32]) -> Result<Cell, Error> {
        let ops = self.ops;
        let name = self.station.name.clone();
        if ops.exists(IBSS) {
            let _ = ops.del_iface(IBSS);
        }
        self.record(Step::Interface { name: IBSS.into() })?;
        let cell = match ops.add_iface(&self.station.phy, IBSS, Kind::Adhoc) {
            Ok(()) => {
                ops.set_managed(IBSS, false);
                cell_mac(ops, IBSS, mac);
                IBSS.to_string()
            }
            Err(e) => {
                tracing::info!(
                    "{} refuses an ad-hoc interface beside its station ({e}); making {name} the cell",
                    self.station.phy
                );
                let key = format!("net/ipv6/conf/{name}/disable_ipv6");
                let was = ops
                    .read(&Path::new("/proc/sys").join(&key))
                    .unwrap_or_else(|| "0".into());
                self.record(Step::Ipv6 {
                    iface: name.clone(),
                    disable_ipv6: was,
                })?;
                self.record(Step::StationType {
                    station: name.clone(),
                })?;
                ops.set_kind(&name, Kind::Adhoc).map_err(|e| {
                    Error::no_radio(format!("Couldn't make {name} an ad-hoc cell: {e}"))
                })?;
                name.clone()
            }
        };
        // IP runs on awdl0. Left alone, the kernel and avahi take the cell
        // for a network too and send plain IPv6 on AWDL's BSSID.
        let _ = ops.sysctl(&format!("net/ipv6/conf/{cell}/disable_ipv6"), "1");
        ops.set_up(&cell, true)
            .map_err(|e| Error::no_radio(format!("Couldn't bring {cell} up: {e}")))?;
        let quirk = &self.station.quirk;
        let bssid = if quirk.cell_own_bssid {
            IBSS_OWN_BSSID
        } else {
            owly_awdl::BSSID
        };
        let start = |f: u32, ht40: bool| {
            let width = if ht40 { 40 } else { 20 };
            if let Err(e) = ops.join_ibss(&cell, f, bssid, ht40) {
                tracing::info!("no {width} MHz ad-hoc cell on {f} MHz: {e}");
                return false;
            }
            // mac80211 scans the channel once before it starts the cell.
            if self.wait(Duration::from_secs(10), || ops.link_freq(&cell) == Some(f)) {
                return true;
            }
            tracing::info!("the {width} MHz ad-hoc cell on {f} MHz didn't start");
            let _ = ops.leave_ibss(&cell);
            false
        };
        for &f in freqs {
            // 2.4 GHz has no room for the second channel.
            let ht40 = quirk.cell_ht40 && f > 5000 && start(f, true);
            if ht40 || start(f, false) {
                return Ok(Cell {
                    iface: cell,
                    freq: f,
                    bssid,
                    ht40,
                });
            }
        }
        Err(Error::no_radio(
            "Couldn't start AWDL's ad-hoc cell on any of AirDrop's channels.",
        ))
    }

    /// The cell on a card without ad-hoc mode: a hidden AP on the station's
    /// MAC, run by hostapd. It beacons every 1000 TU rather than the cell's
    /// 10000: the RTL8852BU's driver holds starting and stopping an AP for
    /// its beacons, so 10 s beacons made a start take 21.6 s and a stop 15 s.
    fn ap_cell(&mut self, mac: MacAddr, freqs: &[u32]) -> Result<(u32, Child), Error> {
        let ops = self.ops;
        let hostapd = self.settings.hostapd.clone();
        if !hostapd.exists() {
            return Err(Error::no_radio(format!(
                "This Wi-Fi card has no ad-hoc mode, and there's no hostapd ({}) to run a hidden AP instead.",
                hostapd.display()
            )));
        }
        if ops.exists(AP) {
            let _ = ops.del_iface(AP);
        }
        self.record(Step::Interface { name: AP.into() })?;
        ops.add_iface(&self.station.phy, AP, Kind::Ap)
            .map_err(|e| Error::no_radio(format!("Couldn't add the AP interface {AP}: {e}")))?;
        cell_mac(ops, AP, mac);
        let _ = ops.sysctl(&format!("net/ipv6/conf/{AP}/disable_ipv6"), "1");
        ops.set_managed(AP, false);
        let run = &self.settings.run_dir;
        let conf = run.file("hostapd.conf");
        let log = run.file("hostapd.log");
        for &f in freqs {
            let channel = social_channel(f).expect("a social channel");
            write_hostapd_conf(&conf, channel)
                .map_err(|e| Error::no_radio(format!("{}: {e}", conf.display())))?;
            let mut child = spawn_hostapd(&hostapd, &conf, &log)
                .map_err(|e| Error::no_radio(format!("Couldn't start hostapd: {e}")))?;
            let process = Process::of(child.id())
                .ok_or_else(|| Error::no_radio("hostapd exited at once."))?;
            self.record(Step::Process {
                what: "hostapd".into(),
                process,
            })?;
            let started = self.wait(Duration::from_secs(5), || {
                matches!(child.try_wait(), Ok(None)) && ops.link_freq(AP) == Some(f)
            });
            if started {
                return Ok((f, child));
            }
            tracing::info!("no hidden AP on {f} MHz");
            process.stop(Duration::from_secs(2));
            let _ = child.wait();
        }
        Err(Error::no_radio(
            "Couldn't start the hidden AP on any of AirDrop's channels.",
        ))
    }

    /// The active-monitor radio, for cards with neither ad-hoc mode nor
    /// injection while associated. The monitor is an active one, which ACKs
    /// unicast to its own address, so it carries the station's MAC and
    /// stands in for the cell. An active monitor alone accepted channel
    /// changes but stayed on its old channel (MT7612U, kernel 7.2), so the
    /// station becomes a passive monitor first, which gives mac80211 the
    /// channel context that makes them take effect; it's tuned too, since
    /// with only the active monitor set to 44 an MT7612U heard nothing.
    fn active_monitor(&mut self, mac: MacAddr, freqs: &[u32]) -> Result<u32, Error> {
        let ops = self.ops;
        let name = self.station.name.clone();
        self.record(Step::StationType {
            station: name.clone(),
        })?;
        ops.set_kind(&name, Kind::Monitor { active: false })
            .and_then(|()| ops.set_up(&name, true))
            .map_err(|e| Error::no_radio(format!("Couldn't make {name} a monitor: {e}")))?;
        self.monitor(Kind::Monitor { active: true }, mac)?;
        for &f in freqs {
            let _ = ops.set_freq(&name, f);
            match ops.set_freq(MONITOR, f) {
                Ok(()) => return Ok(f),
                Err(e) => tracing::info!("the active monitor can't tune to {f} MHz: {e}"),
            }
        }
        Err(Error::no_radio(
            "Couldn't tune the active monitor to any of AirDrop's channels.",
        ))
    }

    /// Polls `done` every 50 ms for up to `limit`.
    fn wait(&self, limit: Duration, mut done: impl FnMut() -> bool) -> bool {
        let mut waited = Duration::ZERO;
        loop {
            if done() {
                return true;
            }
            if waited >= limit {
                return false;
            }
            self.ops.sleep(Duration::from_millis(50));
            waited += Duration::from_millis(50);
        }
    }
}

fn no_channels() -> Error {
    Error::no_radio(
        "This Wi-Fi card may not transmit on any of AirDrop's channels (6, 44, 149) here.",
    )
}

/// A random, locally administered unicast MAC.
fn random_local_mac() -> std::io::Result<MacAddr> {
    let mut b = [0u8; 6];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut b)?;
    b[0] = (b[0] & 0xfc) | 0x02;
    Ok(MacAddr(b))
}

/// Gives the cell or hidden AP the station's MAC, the address the phone
/// sends to, so it ACKs the phone's unicast. A cell left on a MAC of its
/// own still lets the monitor hear everything, only unACKed, so a driver
/// that refuses gets a warning rather than no radio, as in legacy.
fn cell_mac(ops: &dyn Ops, iface: &str, mac: MacAddr) {
    if let Err(e) = ops.set_mac(iface, mac) {
        tracing::warn!(
            "couldn't give {iface} the station's MAC {mac}, so it won't ACK the phone: {e}"
        );
    }
}

/// A hidden, WPA2-protected AP with a random name and passphrase, so
/// nothing ever joins it: it's there for its MAC to ACK the phone.
fn write_hostapd_conf(path: &Path, channel: u8) -> std::io::Result<()> {
    use std::io::Write;
    let mut random = [0u8; 20];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut random)?;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let conf = format!(
        "interface={AP}\ndriver=nl80211\nssid=owly-{}\nignore_broadcast_ssid=1\nhw_mode={}\nchannel={channel}\nieee80211n=1\nbeacon_int=1000\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase={}\n",
        hex(&random[..4]),
        if channel == 6 { "g" } else { "a" },
        hex(&random[4..]),
    );
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(conf.as_bytes())
}

/// hostapd in the foreground, in a process group of its own, logging to
/// `log`.
fn spawn_hostapd(binary: &Path, conf: &Path, log: &Path) -> std::io::Result<Child> {
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)?;
    Command::new(binary)
        .arg(conf)
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out)
        .process_group(0)
        .spawn()
}
