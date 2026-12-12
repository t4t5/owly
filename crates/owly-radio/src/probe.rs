//! The capability probe: which card the radio would use, what nl80211 says
//! it can do, what the quirks table knows about it, and what stands in the
//! way. Needs no root and changes nothing, so `owly doctor` and owlyd's
//! `Probe()` run it for anyone.

use std::path::Path;

use crate::radio::{Capabilities, Missing};
use serde::Serialize;

use crate::injection::AWDL_IFACE;
use crate::injection::{AP, GO, IBSS, Injection, MONITOR, Settings};
use crate::nl80211::{IfType, Wiphy};
use crate::quirks::{Mode, Quirk, Source, Status};
use crate::rundir::RunDir;
use crate::sys::Ops;

/// AWDL's social channels (AWDL-11) and their frequencies.
pub const SOCIAL: [(u8, u32); 3] = [(6, 2437), (44, 5220), (149, 5745)];

/// The social channel at a frequency.
pub fn social_channel(freq: u32) -> Option<u8> {
    SOCIAL.iter().find(|(_, f)| *f == freq).map(|(c, _)| *c)
}

pub fn social_freq(channel: u8) -> Option<u32> {
    SOCIAL.iter().find(|(c, _)| *c == channel).map(|(_, f)| *f)
}

/// The station the radio runs beside or in place of, and the card behind
/// it.
#[derive(Debug, Clone)]
pub struct Station {
    pub name: String,
    pub driver: String,
    pub device: Option<String>,
    pub phy: String,
    pub quirk: Quirk,
    pub source: Source,
    /// None when nl80211 couldn't be read.
    pub wiphy: Option<Wiphy>,
    /// The global regulatory domain, `00` for the world.
    pub regdom: Option<String>,
    /// rfkill blocks the card: Wi-Fi is turned off.
    pub blocked: bool,
}

impl Station {
    /// The channels to try where the mode picks one, in order, of those
    /// the card may transmit on: as frequencies.
    pub fn tx_channels(&self, settings: &Settings) -> Vec<u32> {
        self.channel_order(settings)
            .filter(|f| self.card_may_transmit(*f))
            .filter(|f| *f < 5000 || !self.world_only(settings))
            .collect()
    }

    /// Whether the world's regulatory domain keeps AirDrop off 5 GHz: the
    /// kernel's domain is `00`, the driver doesn't keep its own and
    /// `/etc/owly/radio.toml` names no country to ask for. The world's
    /// domain makes 5 GHz no-IR, but the channels a card has heard an AP
    /// on can lose that flag (cfg80211's beacon hints), and a phone never
    /// comes to a computer that runs AirDrop there.
    ///
    /// Only exclusive and active-monitor modes, which take the station off
    /// its AP and pick a channel of their own.
    pub fn world_only(&self, settings: &Settings) -> bool {
        matches!(self.quirk.mode, Mode::Exclusive | Mode::ActiveMonitor)
            && settings.country.is_none()
            && self.regdom.as_deref() == Some("00")
            && !self.wiphy.as_ref().is_some_and(|w| w.self_managed_reg)
    }

    /// Whether [`Station::world_only`] left out a 5 GHz channel the card
    /// would otherwise have transmitted on.
    fn kept_off_5ghz(&self, settings: &Settings) -> bool {
        self.world_only(settings)
            && self
                .channel_order(settings)
                .any(|f| f > 5000 && self.card_may_transmit(f))
    }

    fn channel_order<'a>(&'a self, settings: &'a Settings) -> impl Iterator<Item = u32> + 'a {
        settings
            .channels
            .as_ref()
            .unwrap_or(&self.quirk.channels)
            .iter()
            .filter_map(|c| social_freq(*c))
    }

    fn card_may_transmit(&self, freq: u32) -> bool {
        self.wiphy
            .as_ref()
            .and_then(|w| w.channel(freq))
            .is_some_and(|c| c.may_transmit())
    }

    pub fn has(&self, t: IfType) -> bool {
        self.wiphy.as_ref().is_some_and(|w| w.supports(t))
    }

    pub fn active_monitor(&self) -> bool {
        self.wiphy.as_ref().is_some_and(|w| w.active_monitor)
    }
}

/// The station: the one `/etc/owly/radio.toml` names. With none named, it
/// prefers a card that can run as things are, then a tested one, then one
/// that isn't disruptive, then one that would run on 5 GHz (channel 44 or
/// 149), and of equals takes the first managed interface by name. A card is
/// disruptive when running on it would take down a Wi-Fi connection: it's
/// connected, and its mode is exclusive or active monitor, which have Wi-Fi
/// down for the session.
///
/// Refuses a card the quirks table doesn't mark tested unless allowed.
pub fn find_station(ops: &dyn Ops, settings: &Settings) -> Result<Station, Missing> {
    choose_station(ops, settings).0
}

/// [`find_station`] and, where it had several interfaces to choose from,
/// which it took and why: for the log.
pub(crate) fn choose_station(
    ops: &dyn Ops,
    settings: &Settings,
) -> (Result<Station, Missing>, Option<String>) {
    let ours = [AWDL_IFACE, MONITOR, IBSS, AP, GO];
    let names: Vec<String> = match &settings.station {
        Some(s) if ops.exists(s) => return (station(ops, settings, s), None),
        Some(s) => {
            let gone = format!("The Wi-Fi interface Owly is set to use, {s}, doesn't exist.");
            return (Err(missing("hardware", gone)), None);
        }
        None => ops
            .wifi_interfaces()
            .into_iter()
            .filter(|i| {
                !ours.contains(&i.as_str()) && ops.iface_type(i).as_deref() == Some("managed")
            })
            .collect(),
    };
    let mut ranked: Vec<_> = names
        .iter()
        .map(|i| {
            let found = station(ops, settings, i);
            (rank(ops, settings, i, &found), found)
        })
        .collect();
    // The first of the lowest.
    let Some(at) = (0..ranked.len()).min_by_key(|&i| ranked[i].0) else {
        let none = "This computer has no Wi-Fi interface that Owly can use.";
        return (Err(missing("hardware", none)), None);
    };
    let (best, found) = ranked.swap_remove(at);
    let why = ranked.iter().map(|(rank, _)| *rank).min().map(|next| {
        format!(
            "no station is set: using {} (of {}), since {}",
            names[at],
            names.join(", "),
            best.over(next)
        )
    });
    (found, why)
}

/// The station on an interface and the card behind it, unless the quirks
/// table and the settings refuse the card.
fn station(ops: &dyn Ops, settings: &Settings, name: &str) -> Result<Station, Missing> {
    let name = name.to_string();
    let driver = ops.driver(&name).unwrap_or_default();
    let device = ops.device_id(&name);
    let (quirk, source) = settings.quirks.get(&driver, device.as_deref());
    let card = if driver.is_empty() {
        "unknown driver".to_string()
    } else {
        match &device {
            Some(d) => format!("{driver}, {d}"),
            None => driver.clone(),
        }
    };
    match quirk.status {
        Status::Tested => {}
        _ if settings.allow_untested => {}
        // A card with its own entry has worked somewhere, just not well or
        // widely enough to be on by default: don't tell its owner it's
        // never been tried.
        Status::Untested if source == Source::Fallback => {
            return Err(missing(
                "hardware",
                format!(
                    "Owly hasn't been tested on this computer's Wi-Fi ({card}). To try it anyway, set allow_untested = true in /etc/owly/radio.toml, and please report how it goes."
                ),
            ));
        }
        Status::Untested => {
            let why = quirk
                .issues
                .first()
                .map(|i| format!("{i} "))
                .unwrap_or_default();
            return Err(missing(
                "hardware",
                format!(
                    "Owly isn't on by default for this computer's Wi-Fi ({card}) yet, though it has worked on other machines (see Supported hardware in Owly's README). {why}To use it, set allow_untested = true in /etc/owly/radio.toml, and please report how it goes."
                ),
            ));
        }
        Status::Broken => {
            let why = quirk.issues.first().cloned().unwrap_or_default();
            return Err(missing(
                "hardware",
                format!(
                    "Owly is known not to work on this computer's Wi-Fi ({card}). {why} To try it anyway, set allow_untested = true in /etc/owly/radio.toml."
                ),
            ));
        }
    }
    let phy = ops
        .phy(&name)
        .ok_or_else(|| missing("hardware", format!("{name} has no Wi-Fi radio behind it.")))?;
    let wiphy = ops.wiphy(&phy);
    let blocked = ops.rfkill_blocked(&phy);
    let mut quirk = quirk.clone();
    // Concurrent mode keeps Wi-Fi connected; with none to keep, exclusive
    // mode runs instead, as it did on these cards before.
    if quirk.mode == Mode::Concurrent && ops.link_freq(&name).is_none() {
        quirk.mode = Mode::Exclusive;
        quirk.issues = vec![
            "Wi-Fi isn't connected, so AirDrop runs in exclusive mode. Connected, it runs beside Wi-Fi and keeps it up.".into(),
        ];
    }
    Ok(Station {
        name,
        driver,
        device,
        phy,
        quirk,
        source,
        wiphy,
        regdom: ops.regdom(),
        blocked,
    })
}

/// How a station compares with the others when `/etc/owly/radio.toml` names
/// none: the lowest is used. What decides comes first, so a card that can't
/// run as things are never comes before one that can, whatever else is true
/// of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    /// The report has something missing for it: it can't run as things are.
    cant_run: bool,
    /// Tested, then untested, then broken.
    status: u8,
    /// Its Wi-Fi is connected and its mode takes that down for the session.
    disrupts: bool,
    /// It wouldn't run on 44 or 149, where an iPhone gives AWDL more slots
    /// than on 6.
    off_5ghz: bool,
}

impl Rank {
    /// What puts this rank before one that's no lower.
    fn over(self, other: Rank) -> &'static str {
        if self.cant_run != other.cant_run {
            "it's the only one that can run as things are"
        } else if self.status != other.status {
            "it's better tested"
        } else if self.disrupts != other.disrupts {
            "it takes no Wi-Fi connection down"
        } else if self.off_5ghz != other.off_5ghz {
            "it would run on 5 GHz"
        } else {
            "it's the first of equals"
        }
    }
}

fn rank(ops: &dyn Ops, settings: &Settings, name: &str, found: &Result<Station, Missing>) -> Rank {
    let mut caps = Capabilities::none();
    if let Ok(station) = found {
        describe(ops, settings, station, &mut caps);
    }
    // A refused card has a status too.
    let driver = ops.driver(name).unwrap_or_default();
    let (quirk, _) = settings.quirks.get(&driver, ops.device_id(name).as_deref());
    Rank {
        cant_run: found.is_err() || !caps.missing.is_empty(),
        status: match quirk.status {
            Status::Tested => 0,
            Status::Untested => 1,
            Status::Broken => 2,
        },
        // Shared and concurrent modes leave Wi-Fi connected, and a
        // concurrent card that isn't connected has nothing to take down.
        disrupts: matches!(quirk.mode, Mode::Exclusive | Mode::ActiveMonitor)
            && ops.link_freq(name).is_some(),
        off_5ghz: !matches!(caps.channel, Some(44 | 149)),
    }
}

/// A card's abilities, from nl80211.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Card {
    pub phy: String,
    /// An ad-hoc cell, for exclusive mode.
    pub ibss: bool,
    /// An AP, for exclusive mode's hidden AP on cards without ad-hoc mode.
    pub ap: bool,
    /// An active monitor, which ACKs unicast to its own address.
    pub active_monitor: bool,
    /// A monitor interface beside the station, for shared mode. Whether
    /// the card can also inject while associated only a test shows; the
    /// quirks table records it.
    pub monitor_beside_station: bool,
    /// An ad-hoc interface beside the station; else exclusive mode makes
    /// the station itself the cell.
    pub ibss_beside_station: bool,
    /// A P2P group owner beside the station, each on a channel of its own,
    /// for concurrent mode.
    pub go_beside_station: bool,
    /// The driver keeps its own regulatory domain (Intel's LAR).
    pub self_managed_reg: bool,
    /// The global regulatory domain.
    pub regdom: Option<String>,
    /// AWDL's social channels (AWDL-11), and whether the card may transmit
    /// on each. In [`capabilities`], 5 GHz is `world` where
    /// [`Station::world_only`] keeps AirDrop off it.
    pub channels: Vec<ChannelUse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelUse {
    pub channel: u8,
    pub freq: u32,
    /// The card has it and may start transmitting there.
    pub transmit: bool,
    /// Why not, when it may not: `absent`, `disabled`, `no-ir` or `radar`
    /// from the card, or `world`: the world's regulatory domain and no
    /// country set, which keep AirDrop off 5 GHz.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<&'static str>,
}

/// What nl80211 says the card can do.
pub fn card(ops: &dyn Ops, station: &Station) -> Option<Card> {
    let w = station.wiphy.as_ref()?;
    let channels = SOCIAL
        .iter()
        .map(|&(channel, freq)| {
            let why = match w.channel(freq) {
                None => Some("absent"),
                Some(c) if c.disabled => Some("disabled"),
                Some(c) if c.radar => Some("radar"),
                Some(c) if c.no_ir => Some("no-ir"),
                Some(_) => None,
            };
            ChannelUse {
                channel,
                freq,
                transmit: why.is_none(),
                why,
            }
        })
        .collect();
    Some(Card {
        phy: station.phy.clone(),
        ibss: w.supports(IfType::Adhoc),
        ap: w.supports(IfType::Ap),
        active_monitor: w.active_monitor,
        monitor_beside_station: w.allows(&[IfType::Station, IfType::Monitor]),
        ibss_beside_station: w.allows(&[IfType::Station, IfType::Adhoc, IfType::Monitor]),
        go_beside_station: w.allows_on(&[IfType::Station, IfType::P2pGo, IfType::Monitor], 2),
        self_managed_reg: w.self_managed_reg,
        regdom: ops.regdom(),
        channels,
    })
}

/// The report with the settings in `/etc/owly/radio.toml`, without owlyd:
/// what `owly doctor` and the omdrop hooks say when owlyd can't be reached.
pub fn from_config(run: RunDir) -> Capabilities {
    match Injection::from_config(run) {
        Ok(backend) => backend.probe(),
        Err(e) => {
            let mut caps = Capabilities::none();
            caps.missing.push(missing(
                "backend",
                format!("Owly's radio settings can't be read: {e}"),
            ));
            caps
        }
    }
}

/// The whole report.
pub fn capabilities(ops: &dyn Ops, settings: &Settings) -> Capabilities {
    let mut caps = Capabilities::none();
    caps.issues.extend(firewall(ops));
    match find_station(ops, settings) {
        Ok(station) => describe(ops, settings, &station, &mut caps),
        Err(m) => caps.missing.push(m),
    }
    caps
}

/// The report on a station: its card, the mode and channel it would run on,
/// and what stands in the way.
fn describe(ops: &dyn Ops, settings: &Settings, station: &Station, caps: &mut Capabilities) {
    caps.hardware = true;
    caps.station = Some(station.name.clone());
    caps.driver = Some(station.driver.clone());
    caps.device = station.device.clone();
    caps.status = Some(station.quirk.status);
    caps.mode = Some(station.quirk.mode);
    let mut card = card(ops, station);
    // As tx_channels() sees them, so the channels agree with the one picked.
    if let Some(c) = &mut card
        && station.world_only(settings)
    {
        for ch in c
            .channels
            .iter_mut()
            .filter(|ch| ch.freq > 5000 && ch.transmit)
        {
            ch.transmit = false;
            ch.why = Some("world");
        }
    }
    caps.card = card.clone();
    caps.issues
        .splice(0..0, station.quirk.issues.iter().cloned());
    let Some(card) = &card else {
        caps.missing.push(missing(
            "backend",
            format!("Owly can't read what {} can do from nl80211.", station.name),
        ));
        return;
    };
    if let Some(m) = mode_problem(station, settings, card) {
        caps.missing.push(m);
        return;
    }
    if station.blocked {
        caps.missing.push(missing("radio", turned_off()));
        return;
    }
    match station.quirk.mode {
        Mode::Shared => match ops.link_freq(&station.name) {
            None => caps.missing.push(missing(
                "radio",
                "Wi-Fi isn't connected, and AirDrop shares its channel. Connect to Wi-Fi first.",
            )),
            Some(f) => match social_channel(f) {
                Some(c) => caps.channel = Some(c),
                None => caps.missing.push(missing("radio", wrong_channel(f))),
            },
        },
        Mode::Concurrent => {
            caps.channel = station
                .tx_channels(settings)
                .first()
                .and_then(|f| social_channel(*f));
            if caps.channel.is_none() {
                caps.missing
                    .push(missing("radio", no_channel(settings, card)));
            }
        }
        Mode::Exclusive | Mode::ActiveMonitor => {
            let freqs = station.tx_channels(settings);
            caps.channel = freqs.first().and_then(|f| social_channel(*f));
            if caps.channel == Some(6) {
                caps.issues.push(
                    "AirDrop runs on channel 6 here, where it gets one or two of the iPhone's sixteen slots, so transfers are slow: a 2.4 MB photo takes 10-17 s.".into(),
                );
            }
            let pending = settings
                .country
                .as_ref()
                .is_some_and(|c| card.regdom.as_ref() != Some(c) && !card.self_managed_reg);
            if freqs.is_empty() && !pending {
                caps.missing
                    .push(missing("radio", no_channel(settings, card)));
            }
        }
    }
    // Where no channel is left, no_channel() says it already.
    if caps.channel.is_some() && station.kept_off_5ghz(settings) {
        caps.issues.push(world_5ghz().into());
    }
}

/// What the card lacks for the mode its quirks ask for.
fn mode_problem(station: &Station, settings: &Settings, card: &Card) -> Option<Missing> {
    match station.quirk.mode {
        Mode::Shared if !card.monitor_beside_station => Some(missing(
            "hardware",
            "This Wi-Fi card can't run a monitor interface beside its station, which shared mode needs.",
        )),
        Mode::Exclusive if !card.ibss && !card.ap => Some(missing(
            "hardware",
            "This Wi-Fi card has neither ad-hoc mode nor an AP mode, so it can't run exclusive mode.",
        )),
        Mode::Exclusive if !card.ibss && !settings.hostapd.exists() => Some(missing(
            "backend",
            format!(
                "This Wi-Fi card has no ad-hoc mode, so exclusive mode runs a hidden AP, which needs hostapd ({}). Install hostapd.",
                settings.hostapd.display()
            ),
        )),
        Mode::Concurrent if !card.go_beside_station => Some(missing(
            "hardware",
            "This Wi-Fi card can't run a P2P group owner on a channel of its own beside its station, which concurrent mode needs.",
        )),
        Mode::ActiveMonitor if !card.active_monitor => Some(missing(
            "hardware",
            "This Wi-Fi card's quirks ask for active-monitor mode, but the card doesn't support an active monitor.",
        )),
        _ => None,
    }
}

fn no_channel(settings: &Settings, card: &Card) -> String {
    let mut say = "This Wi-Fi card may not transmit on any of AirDrop's channels (6, 44, 149) here"
        .to_string();
    if settings.channels.is_some() {
        say.push_str(" that /etc/owly/radio.toml allows");
    }
    say.push('.');
    if card.regdom.as_deref() == Some("00") && !card.self_managed_reg {
        say.push_str(
            " The kernel's regulatory domain is the world's, which allows little; set country in /etc/owly/radio.toml to where you are.",
        );
    }
    say
}

/// A host firewall that drops the receiver's port leaves the phone with
/// nothing to show (NET-4). ufw's settings file is readable by anyone; its
/// rules aren't, so this can only say it's on.
fn firewall(ops: &dyn Ops) -> Option<String> {
    let conf = ops.read(Path::new("/etc/ufw/ufw.conf"))?;
    conf.lines()
        .any(|l| l.trim() == "ENABLED=yes")
        .then(|| {
            "UFW is on. Unless it allows TCP 8771 from fe80::/10 on awdl0, it blocks the AirDrop receiver and the phone never sees this computer (`omdrop firewall install` adds the rule).".to_string()
        })
}

pub fn missing(id: &'static str, say: impl Into<String>) -> Missing {
    Missing {
        id,
        say: say.into(),
    }
}

/// rfkill blocks the card.
pub fn turned_off() -> &'static str {
    "Wi-Fi is turned off on this computer. Turn it on to use AirDrop."
}

fn world_5ghz() -> &'static str {
    "The kernel's regulatory domain is the world's, which keeps AirDrop off 5 GHz; set country in /etc/owly/radio.toml to where you are."
}

pub fn wrong_channel(freq: u32) -> String {
    format!(
        "Your Wi-Fi network is on {freq} MHz, but AirDrop can only share channel 6, 44 or 149 with it. Moving the router to one of those makes this work."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: AWDL-11
    #[test]
    fn only_the_social_channels() {
        assert_eq!(social_channel(2437), Some(6));
        assert_eq!(social_channel(5220), Some(44));
        assert_eq!(social_channel(5745), Some(149));
        for f in [2412, 5180, 5300, 5240] {
            assert_eq!(social_channel(f), None, "{f}");
        }
        assert_eq!(social_freq(149), Some(5745));
        assert_eq!(social_freq(36), None);
    }

    #[test]
    fn a_choice_of_card_comes_with_its_reason() {
        let rank = |cant_run, status, disrupts, off_5ghz| Rank {
            cant_run,
            status,
            disrupts,
            off_5ghz,
        };
        let best = rank(false, 0, false, false);
        // What decides is what's said, whatever else differs.
        for (other, why) in [
            (rank(true, 1, true, true), "only one that can run"),
            (rank(false, 1, true, true), "better tested"),
            (rank(false, 0, true, true), "no Wi-Fi connection down"),
            (rank(false, 0, false, true), "5 GHz"),
            (best, "first of equals"),
        ] {
            assert!(best.over(other).contains(why), "{other:?}");
        }
    }
}
