//! Rules for the call encryption mode of a server voice channel and for
//! guests in calls.
//!
//! Everything here except [`refuse_call_outsider`] is a plain function of its
//! arguments: nothing is read from the database, Redis or the config, so the
//! same rule can be asked by the join route, a move, the voice webhook and
//! the channel edit, and tested by table.

use revolt_models::v0;
use revolt_result::{ErrorType, Result};

use crate::{
    util::{noemail_guard::is_welcome_server, protected_access::barred_privileged},
    Channel, Database, Server, User, VoiceE2eeMode, VoiceInformation,
};

/// Error text of a join refused because the channel needs an encryption
/// device and the join has none. Apps match on it.
pub const VOICE_MODE_DEVICE_REQUIRED: &str = "voice channel requires an encryption device";

/// Error text of a join refused because the app is older than the
/// Encrypted-only rules. Apps match on it.
pub const VOICE_MODE_APP_TOO_OLD: &str = "voice channel requires a newer app";

/// Error text of the 400 `FailedValidation` the edit route answers for
/// `StoredModeUnknown`
pub const VOICE_MODE_CLEAR_FIRST: &str = "clear the channel's encryption mode first";

/// Error text of the 400 `FailedValidation` answered when an edit that
/// writes a channel's `voice` finds it changed since the edit read it
/// (`update_channel_if_voice`): nothing was written
pub const VOICE_SETTINGS_CHANGED: &str =
    "the channel's voice settings changed during this edit; load them again";

/// What `update_channel_if_voice` requires of a channel's STORED `voice`
/// before it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceExpectation<'a> {
    /// Whatever is stored: the edit writes no voice settings and only needs
    /// the channel as it was stored before the write (its audit "before",
    /// and the guest and call steps after it).
    Any,
    /// Exactly these settings (`None` = no voice settings), compared as
    /// [`stored_voice_matches`] does: the edit writes `voice` from a copy it
    /// read, and a concurrent edit in between must not be written over.
    Stored(Option<&'a VoiceInformation>),
}

/// Whether `stored` voice settings are `expected`, key by key: the user
/// limit, the switch, the call encryption mode (absent and a written-out
/// Automatic are the same mode) and the guest setting (absent and `false`
/// are the same). The rule both database drivers apply. Pure.
pub fn stored_voice_matches(
    stored: Option<&VoiceInformation>,
    expected: Option<&VoiceInformation>,
) -> bool {
    match (stored, expected) {
        (None, None) => true,
        (Some(stored), Some(expected)) => {
            stored.max_users == expected.max_users
                && stored.disabled == expected.disabled
                && stored.e2ee_mode.unwrap_or_default() == expected.e2ee_mode.unwrap_or_default()
                && (stored.allow_guests == Some(true)) == (expected.allow_guests == Some(true))
        }
        _ => false,
    }
}

/// Lowest `voice_mode_level` an app must report to join a channel that
/// requires a device
pub const VOICE_MODE_MIN_CLIENT_LEVEL: u32 = 2;

/// What kind of seat a connection takes in a call
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceSeat {
    /// A user with no encryption device (browsers, bots, guests)
    Bare,
    /// A user with an encryption device
    Device,
    /// The screen-share leg of a primary connection
    ScreenLeg {
        /// Whether the primary connection it belongs to has a device
        primary_has_device: bool,
    },
    /// An identity in no known shape
    Malformed,
}

/// `u` = Bare, `u:d` = Device, `u:d:screen` / `u::screen` = ScreenLeg,
/// anything else (empty user, `u:`, a third segment other than `screen`,
/// more than three segments) = Malformed
pub fn voice_seat_of_identity(identity: &str) -> VoiceSeat {
    let mut segments = identity.split(':');
    let user = segments.next().unwrap_or("");
    let device = segments.next();
    let leg = segments.next();
    let extra = segments.next();

    if user.is_empty() || extra.is_some() {
        return VoiceSeat::Malformed;
    }

    match (device, leg) {
        (None, _) => VoiceSeat::Bare,
        (Some(device), None) if !device.is_empty() => VoiceSeat::Device,
        (Some(device), Some("screen")) => VoiceSeat::ScreenLeg {
            primary_has_device: !device.is_empty(),
        },
        _ => VoiceSeat::Malformed,
    }
}

/// The facts a join or a move is judged on.
///
/// Code outside tests builds this only through
/// [`VoiceAdmission::for_channel`], so the two guest fields always carry
/// every condition listed on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceAdmission {
    /// The channel's stored call encryption mode (`Channel::voice_mode`)
    pub mode: VoiceE2eeMode,
    /// Whether the channel itself takes guests in its calls
    /// (`channel_takes_guest_calls`): a server voice channel that is
    /// enabled, Open with the guest toggle on, not mature and not protected
    pub channel_allows_guests: bool,
    /// Whether a guest may join calls here at all (`guest_voice_joinable`):
    /// everything above, and the channel's own server is in hand, lets
    /// guests in, is not mature and is not the Welcome server, and the
    /// guests feature is on
    pub guests_admissible: bool,
    /// Whether the user is a guest
    pub is_guest: bool,
    /// The seat being taken
    pub seat: VoiceSeat,
    /// Whether the channel has an open call group; only read for a guest
    pub call_group_open: bool,
}

impl VoiceAdmission {
    /// The facts for `channel`, read from the channel and its server.
    ///
    /// `server` is the channel's own server when there is one in hand;
    /// without it no guest is admitted. `welcome_server` is the configured
    /// Welcome server id, if there is one.
    pub fn for_channel(
        channel: &Channel,
        server: Option<&Server>,
        guests_enabled: bool,
        welcome_server: Option<&str>,
        is_guest: bool,
        seat: VoiceSeat,
        call_group_open: bool,
    ) -> VoiceAdmission {
        VoiceAdmission {
            mode: channel.voice_mode(),
            channel_allows_guests: channel_takes_guest_calls(channel),
            guests_admissible: server.is_some_and(|server| {
                guest_voice_joinable(channel, server, guests_enabled, welcome_server)
            }),
            is_guest,
            seat,
            call_group_open,
        }
    }
}

/// Why a seat is refused
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceModeRefusal {
    /// The identity is in no known shape
    MalformedSeat,
    /// The channel stores a mode this build does not know; nobody is seated
    /// until the server is updated
    UnknownMode,
    /// The channel needs an encryption device and the seat has none
    DeviceRequired,
    /// A guest where calls are or may be encrypted: the channel is not
    /// Open, a call group is open, or the guest's seat is not a bare one
    GuestChannelNotOpen,
    /// A guest in an Open channel that does not take guests right now
    GuestsOffHere,
    /// The channel takes calls from its server's members only, and this
    /// person is not let in, or calls are over in the server, or the channel
    /// is not Encrypted-only as such a channel has to be
    CallOutsider,
}

/// Whether `user` is kept out of the calls of `channel`.
///
/// Only a voice channel without a text chat (`no_text`) has this rule; for
/// any other channel nothing is read and nothing is refused. There, the
/// stored mode must be Encrypted-only (with any other mode nobody is let
/// in), the person must be a member of the server and not a staff account
/// that [`barred_privileged`] bars, and the server must not be terminated or
/// past the point where its deletion can be undone
/// (`ServerProtection::calls_stopped`).
///
/// As in `voice_mode_gate`: `Ok(Err(refusal))` is a refusal, `Err` a failed
/// read, which a caller must not take for a yes.
pub async fn refuse_call_outsider(
    db: &Database,
    user: &User,
    channel: &Channel,
) -> Result<Result<(), VoiceModeRefusal>> {
    let Channel::TextChannel {
        server: server_id,
        no_text: true,
        ..
    } = channel
    else {
        return Ok(Ok(()));
    };
    let refused = Ok(Err(VoiceModeRefusal::CallOutsider));

    if channel.voice_mode() != VoiceE2eeMode::EncryptedOnly {
        return refused;
    }

    let server = match db.fetch_server(server_id).await {
        Ok(server) => server,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return refused,
        Err(error) => return Err(error),
    };
    if barred_privileged(user, &server) {
        return refused;
    }
    match db.fetch_member(server_id, &user.id).await {
        Ok(_) => {}
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return refused,
        Err(error) => return Err(error),
    }

    let protection = db.fetch_server_protection(server_id).await?;
    if protection.is_some_and(|protection| protection.calls_stopped()) {
        return refused;
    }

    Ok(Ok(()))
}

/// Whether this seat may be taken. Binds everyone, the server owner
/// included, so it is asked after the permission check and not as part of it.
///
/// A channel whose stored mode this build does not know seats nobody,
/// member or guest, with or without a device: what the mode asks for
/// cannot be told, so no seat can be shown to meet it.
pub fn voice_mode_admits(facts: &VoiceAdmission) -> Result<(), VoiceModeRefusal> {
    if facts.seat == VoiceSeat::Malformed {
        return Err(VoiceModeRefusal::MalformedSeat);
    }

    if facts.mode == VoiceE2eeMode::Unknown {
        return Err(VoiceModeRefusal::UnknownMode);
    }

    if facts.is_guest {
        if facts.mode != VoiceE2eeMode::Open
            || facts.seat != VoiceSeat::Bare
            || facts.call_group_open
        {
            return Err(VoiceModeRefusal::GuestChannelNotOpen);
        }

        if !facts.channel_allows_guests || !facts.guests_admissible {
            return Err(VoiceModeRefusal::GuestsOffHere);
        }

        return Ok(());
    }

    let has_device = matches!(
        facts.seat,
        VoiceSeat::Device
            | VoiceSeat::ScreenLeg {
                primary_has_device: true
            }
    );

    if facts.mode.requires_device() && !has_device {
        return Err(VoiceModeRefusal::DeviceRequired);
    }

    Ok(())
}

/// Whether a guest could be let into calls in this channel, by the stored
/// settings alone (server voice channel, enabled, mode Open, channel toggle
/// on, not mature, not protected)
#[allow(deprecated)]
pub fn channel_takes_guest_calls(channel: &Channel) -> bool {
    match channel {
        Channel::TextChannel {
            nsfw: false,
            protected: false,
            voice: Some(voice),
            ..
        } => !voice.disabled && voice.guests_allowed(),
        _ => false,
    }
}

/// `channel_takes_guest_calls` AND the server takes guests (allow_guests,
/// not mature, not Welcome) AND `guests_enabled`.
///
/// `server` has to be the channel's own server; any other server is a no.
/// `welcome_server` is the configured Welcome server id, if there is one.
#[allow(deprecated)]
pub fn guest_voice_joinable(
    channel: &Channel,
    server: &Server,
    guests_enabled: bool,
    welcome_server: Option<&str>,
) -> bool {
    let in_this_server = match channel {
        Channel::TextChannel {
            server: channel_server,
            ..
        } => channel_server == &server.id,
        _ => false,
    };

    guests_enabled
        && in_this_server
        && channel_takes_guest_calls(channel)
        && server.allow_guests
        && !server.nsfw
        && !is_welcome_server(&server.id, welcome_server)
}

/// Why a voice settings edit is refused
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceEditRefusal {
    /// The body names `Unknown`
    UnknownMode,
    /// `allow_guests` true with a resulting mode other than Open
    GuestsNeedOpen,
    /// `clear_max_users` together with a body `max_users`
    MaxUsersConflict,
    /// Any edit other than one naming `e2ee_mode: Automatic` on a channel
    /// whose stored mode is Unknown
    StoredModeUnknown,
}

/// Stored form: Automatic and "no guests" are left out, and guests are only
/// ever kept beside Open. Unknown is kept as it is.
fn normalized(
    max_users: Option<usize>,
    disabled: bool,
    mode: VoiceE2eeMode,
    guests: bool,
) -> VoiceInformation {
    VoiceInformation {
        max_users,
        disabled,
        e2ee_mode: match mode {
            VoiceE2eeMode::Automatic => None,
            mode => Some(mode),
        },
        allow_guests: if guests && mode == VoiceE2eeMode::Open {
            Some(true)
        } else {
            None
        },
    }
}

/// The voice settings to store after an edit.
///
/// A body with neither `e2ee_mode` nor `allow_guests` (and no
/// `clear_max_users`) is what apps from before the mode existed send: it
/// replaces `max_users` and `disabled` as a whole (`disabled` left out reads
/// as false) and keeps the stored mode and guest setting. Any other body is
/// merged: each key is the body's value, else the stored one.
/// `body == None` with `clear_max_users` is a merge-mode edit that only
/// clears the limit. `body == None` without it is not an edit: it answers
/// the stored settings (normalized) for reading, and that answer is never
/// written.
///
/// Leaving Open drops the guest setting without a refusal; asking for
/// guests with a resulting mode other than Open is refused.
///
/// While the stored mode is Unknown, the only edit that succeeds is a body
/// naming `e2ee_mode: Automatic`, which clears the mode key and merges its
/// other keys as usual. Everything else is refused: a body naming no mode
/// or a clear alone would write the word "Unknown" back over a mode a newer
/// build wrote, and a body naming Open or EncryptedOnly would replace a
/// mode whose meaning is not known here with another.
///
/// Refusals are checked in this order: `MaxUsersConflict`, `UnknownMode`,
/// `StoredModeUnknown`, `GuestsNeedOpen`.
///
/// Result is normalized: Automatic -> None, allow_guests false -> None,
/// allow_guests dropped unless the mode is Open.
///
/// With no stored voice this still answers settings to store, so a caller
/// that must not turn a text channel into a voice channel checks that first.
pub fn merge_voice_edit(
    stored: Option<&VoiceInformation>,
    body: Option<&v0::DataEditVoiceInformation>,
    clear_max_users: bool,
) -> Result<VoiceInformation, VoiceEditRefusal> {
    let stored_max_users = stored.and_then(|voice| voice.max_users);
    let stored_disabled = stored.map(|voice| voice.disabled).unwrap_or(false);
    let stored_mode = stored.map(|voice| voice.mode()).unwrap_or_default();
    let stored_guests = stored.map(|voice| voice.guests_allowed()).unwrap_or(false);

    let Some(body) = body else {
        if !clear_max_users {
            // Not an edit; this answer is only read.
            return Ok(normalized(
                stored_max_users,
                stored_disabled,
                stored_mode,
                stored_guests,
            ));
        }

        if stored_mode == VoiceE2eeMode::Unknown {
            return Err(VoiceEditRefusal::StoredModeUnknown);
        }

        return Ok(normalized(None, stored_disabled, stored_mode, stored_guests));
    };

    if clear_max_users && body.max_users.is_some() {
        return Err(VoiceEditRefusal::MaxUsersConflict);
    }

    let body_mode = body.e2ee_mode.map(VoiceE2eeMode::from);
    if body_mode == Some(VoiceE2eeMode::Unknown) {
        return Err(VoiceEditRefusal::UnknownMode);
    }

    if stored_mode == VoiceE2eeMode::Unknown && body_mode != Some(VoiceE2eeMode::Automatic) {
        return Err(VoiceEditRefusal::StoredModeUnknown);
    }

    if body_mode.is_none() && body.allow_guests.is_none() && !clear_max_users {
        return Ok(normalized(
            body.max_users,
            body.disabled.unwrap_or(false),
            stored_mode,
            stored_guests,
        ));
    }

    let mode = body_mode.unwrap_or(stored_mode);
    if body.allow_guests == Some(true) && mode != VoiceE2eeMode::Open {
        return Err(VoiceEditRefusal::GuestsNeedOpen);
    }

    let max_users = if clear_max_users {
        None
    } else {
        body.max_users.or(stored_max_users)
    };

    Ok(normalized(
        max_users,
        body.disabled.unwrap_or(stored_disabled),
        mode,
        body.allow_guests.unwrap_or(stored_guests),
    ))
}

/// Normalized stored form of voice settings given at channel creation;
/// refuses Unknown and guests without Open
pub fn normalize_new_voice(
    voice: &v0::VoiceInformation,
) -> Result<VoiceInformation, VoiceEditRefusal> {
    let mode = voice.e2ee_mode.map(VoiceE2eeMode::from).unwrap_or_default();
    if mode == VoiceE2eeMode::Unknown {
        return Err(VoiceEditRefusal::UnknownMode);
    }

    let guests = voice.allow_guests == Some(true);
    if guests && mode != VoiceE2eeMode::Open {
        return Err(VoiceEditRefusal::GuestsNeedOpen);
    }

    Ok(normalized(voice.max_users, voice.disabled, mode, guests))
}

fn mode_of(voice: Option<&VoiceInformation>) -> VoiceE2eeMode {
    voice.map(|voice| voice.mode()).unwrap_or_default()
}

fn guests_of(voice: Option<&VoiceInformation>) -> bool {
    voice.map(|voice| voice.guests_allowed()).unwrap_or(false)
}

/// Whether going from `before` to `after` newly sets a non-Automatic mode
/// or newly turns guests on (what the `voice_e2ee_mode` flag gates).
/// Unchanged values and moves toward Automatic / guests off are false.
/// No voice settings read as Automatic with no guests.
pub fn voice_edit_needs_mode_feature(
    before: Option<&VoiceInformation>,
    after: Option<&VoiceInformation>,
) -> bool {
    let mode = mode_of(after);

    (mode != VoiceE2eeMode::Automatic && mode != mode_of(before))
        || (guests_of(after) && !guests_of(before))
}

/// Whether going from `before` to `after` makes calls less protected: to
/// Open; EncryptedOnly/Unknown to Automatic; guests newly on. No voice
/// settings before read as Automatic with no guests; a channel that stops
/// being a voice channel (`after == None`) does not weaken.
pub fn voice_edit_weakens(
    before: Option<&VoiceInformation>,
    after: Option<&VoiceInformation>,
) -> bool {
    if after.is_none() {
        return false;
    }

    let old = mode_of(before);
    let new = mode_of(after);

    (new == VoiceE2eeMode::Open && old != VoiceE2eeMode::Open)
        || (old.requires_device() && new == VoiceE2eeMode::Automatic)
        || (guests_of(after) && !guests_of(before))
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use revolt_models::v0;

    use super::*;
    use crate::{
        server_protection_tests::{protection, put_protection},
        Channel, Member, MemberCompositeKey, Server, ServerProtection, ServerProtectionState,
        VoiceE2eeMode, VoiceInformation,
    };

    const MODES: [VoiceE2eeMode; 4] = [
        VoiceE2eeMode::Automatic,
        VoiceE2eeMode::Open,
        VoiceE2eeMode::EncryptedOnly,
        VoiceE2eeMode::Unknown,
    ];

    const SEATS: [VoiceSeat; 5] = [
        VoiceSeat::Bare,
        VoiceSeat::Device,
        VoiceSeat::ScreenLeg {
            primary_has_device: true,
        },
        VoiceSeat::ScreenLeg {
            primary_has_device: false,
        },
        VoiceSeat::Malformed,
    ];

    fn stored(
        max_users: Option<usize>,
        disabled: bool,
        e2ee_mode: Option<VoiceE2eeMode>,
        allow_guests: Option<bool>,
    ) -> VoiceInformation {
        VoiceInformation {
            max_users,
            disabled,
            e2ee_mode,
            allow_guests,
        }
    }

    fn body(
        max_users: Option<usize>,
        disabled: Option<bool>,
        e2ee_mode: Option<v0::VoiceE2eeMode>,
        allow_guests: Option<bool>,
    ) -> v0::DataEditVoiceInformation {
        v0::DataEditVoiceInformation {
            max_users,
            disabled,
            e2ee_mode,
            allow_guests,
        }
    }

    #[test]
    fn the_refusal_texts_and_the_level_are_the_ones_apps_know() {
        assert_eq!(
            VOICE_MODE_DEVICE_REQUIRED,
            "voice channel requires an encryption device"
        );
        assert_eq!(VOICE_MODE_APP_TOO_OLD, "voice channel requires a newer app");
        assert_eq!(
            VOICE_MODE_CLEAR_FIRST,
            "clear the channel's encryption mode first"
        );
        assert_ne!(VOICE_MODE_DEVICE_REQUIRED, VOICE_MODE_APP_TOO_OLD);
        assert_ne!(VOICE_MODE_CLEAR_FIRST, VOICE_MODE_DEVICE_REQUIRED);
        assert_ne!(VOICE_MODE_CLEAR_FIRST, VOICE_MODE_APP_TOO_OLD);
        assert_eq!(
            VOICE_SETTINGS_CHANGED,
            "the channel's voice settings changed during this edit; load them again"
        );
        for other in [
            VOICE_MODE_DEVICE_REQUIRED,
            VOICE_MODE_APP_TOO_OLD,
            VOICE_MODE_CLEAR_FIRST,
        ] {
            assert_ne!(VOICE_SETTINGS_CHANGED, other);
        }
        assert_eq!(VOICE_MODE_MIN_CLIENT_LEVEL, 2);
    }

    /// The F3 comparison: each key matters, and only the two spellings of
    /// one stored value (an absent mode and a written-out Automatic; absent
    /// and `false` guests) compare equal. Controls: a strict `==` fails the
    /// spelling rows; any key dropped from the comparison fails its row.
    #[test]
    fn stored_voice_matches_compares_every_key() {
        let base = VoiceInformation {
            max_users: Some(5),
            disabled: false,
            e2ee_mode: Some(VoiceE2eeMode::EncryptedOnly),
            allow_guests: None,
        };
        assert!(stored_voice_matches(None, None));
        assert!(stored_voice_matches(Some(&base), Some(&base)));
        assert!(!stored_voice_matches(Some(&base), None));
        assert!(!stored_voice_matches(None, Some(&base)));

        for other in [
            VoiceInformation { max_users: None, ..base.clone() },
            VoiceInformation { max_users: Some(6), ..base.clone() },
            VoiceInformation { disabled: true, ..base.clone() },
            VoiceInformation { e2ee_mode: None, ..base.clone() },
            VoiceInformation { e2ee_mode: Some(VoiceE2eeMode::Open), ..base.clone() },
            VoiceInformation { e2ee_mode: Some(VoiceE2eeMode::Unknown), ..base.clone() },
            VoiceInformation { allow_guests: Some(true), ..base.clone() },
        ] {
            assert!(!stored_voice_matches(Some(&base), Some(&other)), "{other:?}");
            assert!(!stored_voice_matches(Some(&other), Some(&base)), "{other:?}");
        }

        let automatic = |mode| VoiceInformation { e2ee_mode: mode, ..Default::default() };
        assert!(stored_voice_matches(
            Some(&automatic(None)),
            Some(&automatic(Some(VoiceE2eeMode::Automatic)))
        ));
        let guests = |allow| VoiceInformation { allow_guests: allow, ..Default::default() };
        assert!(stored_voice_matches(Some(&guests(None)), Some(&guests(Some(false)))));
        assert!(!stored_voice_matches(Some(&guests(None)), Some(&guests(Some(true)))));
    }

    #[test]
    fn an_identity_is_classified_by_its_segments() {
        let leg = |primary_has_device| VoiceSeat::ScreenLeg { primary_has_device };

        let rows = [
            ("", VoiceSeat::Malformed),
            (":", VoiceSeat::Malformed),
            ("u:", VoiceSeat::Malformed),
            ("u", VoiceSeat::Bare),
            ("u:d", VoiceSeat::Device),
            ("u:d:screen", leg(true)),
            ("u::screen", leg(false)),
            ("u:d:x", VoiceSeat::Malformed),
            ("u:d:screen:extra", VoiceSeat::Malformed),
            ("u::screen:extra", VoiceSeat::Malformed),
            (":d", VoiceSeat::Malformed),
            (":d:screen", VoiceSeat::Malformed),
            ("::screen", VoiceSeat::Malformed),
            ("::", VoiceSeat::Malformed),
            ("u::", VoiceSeat::Malformed),
            ("u:d:", VoiceSeat::Malformed),
            ("u::x", VoiceSeat::Malformed),
            ("u:d:SCREEN", VoiceSeat::Malformed),
            ("u:d:screen:", VoiceSeat::Malformed),
            ("u:d:e:screen", VoiceSeat::Malformed),
            ("01HZXUSER0000000000000000A", VoiceSeat::Bare),
            ("01HZXUSER0000000000000000A:DEVICEAAAA", VoiceSeat::Device),
            ("01HZXUSER0000000000000000A:DEVICEAAAA:screen", leg(true)),
            ("01HZXUSER0000000000000000A::screen", leg(false)),
        ];

        for (identity, expected) in rows {
            assert_eq!(voice_seat_of_identity(identity), expected, "{identity:?}");
        }
    }

    /// The admission rule written a second time, from the plan's wording
    /// and by seat capability, to check the shipping one against.
    fn expected_admission(facts: &VoiceAdmission) -> Result<(), VoiceModeRefusal> {
        let has_device = match facts.seat {
            VoiceSeat::Malformed => return Err(VoiceModeRefusal::MalformedSeat),
            VoiceSeat::Bare => false,
            VoiceSeat::Device => true,
            VoiceSeat::ScreenLeg { primary_has_device } => primary_has_device,
        };

        match (facts.is_guest, facts.mode) {
            (_, VoiceE2eeMode::Unknown) => Err(VoiceModeRefusal::UnknownMode),
            (true, VoiceE2eeMode::Open)
                if facts.seat == VoiceSeat::Bare && !facts.call_group_open =>
            {
                if facts.channel_allows_guests && facts.guests_admissible {
                    Ok(())
                } else {
                    Err(VoiceModeRefusal::GuestsOffHere)
                }
            }
            (true, _) => Err(VoiceModeRefusal::GuestChannelNotOpen),
            (false, VoiceE2eeMode::EncryptedOnly) if !has_device => {
                Err(VoiceModeRefusal::DeviceRequired)
            }
            (false, _) => Ok(()),
        }
    }

    #[test]
    fn the_admission_rule_over_every_input() {
        let mut rows = 0;
        let mut guests_admitted = 0;
        let mut members_admitted = 0;
        let mut unknown_refused = 0;

        for mode in MODES {
            for seat in SEATS {
                for channel_allows_guests in [false, true] {
                    for guests_admissible in [false, true] {
                        for is_guest in [false, true] {
                            for call_group_open in [false, true] {
                                let facts = VoiceAdmission {
                                    mode,
                                    channel_allows_guests,
                                    guests_admissible,
                                    is_guest,
                                    seat,
                                    call_group_open,
                                };

                                let answer = voice_mode_admits(&facts);
                                assert_eq!(answer, expected_admission(&facts), "{facts:?}");

                                rows += 1;
                                if mode == VoiceE2eeMode::Unknown {
                                    assert!(answer.is_err(), "{facts:?}");
                                }
                                if answer == Err(VoiceModeRefusal::UnknownMode) {
                                    unknown_refused += 1;
                                }
                                if answer.is_ok() {
                                    if is_guest {
                                        guests_admitted += 1;
                                    } else {
                                        members_admitted += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Counted by hand, so the two copies of the rule cannot agree on a
        // wrong answer unnoticed: a guest gets in on exactly one row; a
        // member on 4 seats x 8 in each of Automatic and Open plus 2 seats
        // x 8 in EncryptedOnly and on none in Unknown; and Unknown refuses
        // by its own name on its 4 well-formed seats x 16.
        assert_eq!(rows, 320);
        assert_eq!(guests_admitted, 1);
        assert_eq!(members_admitted, 80);
        assert_eq!(unknown_refused, 64);
    }

    #[test]
    fn the_admission_rule_named_rows() {
        let member = VoiceAdmission {
            mode: VoiceE2eeMode::Automatic,
            channel_allows_guests: false,
            guests_admissible: false,
            is_guest: false,
            seat: VoiceSeat::Bare,
            call_group_open: true,
        };
        let guest = VoiceAdmission {
            mode: VoiceE2eeMode::Open,
            channel_allows_guests: true,
            guests_admissible: true,
            is_guest: true,
            seat: VoiceSeat::Bare,
            call_group_open: false,
        };
        let leg = |primary_has_device| VoiceSeat::ScreenLeg { primary_has_device };

        let rows = [
            ("member, bare, Automatic", member, Ok(())),
            (
                "member, bare, Open",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Open,
                    ..member
                },
                Ok(()),
            ),
            (
                "member, device, Open",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Open,
                    seat: VoiceSeat::Device,
                    ..member
                },
                Ok(()),
            ),
            (
                "member, bare, EncryptedOnly",
                VoiceAdmission {
                    mode: VoiceE2eeMode::EncryptedOnly,
                    ..member
                },
                Err(VoiceModeRefusal::DeviceRequired),
            ),
            (
                "member, bare, Unknown",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Unknown,
                    ..member
                },
                Err(VoiceModeRefusal::UnknownMode),
            ),
            (
                "member, leg of a device, Unknown",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Unknown,
                    seat: leg(true),
                    ..member
                },
                Err(VoiceModeRefusal::UnknownMode),
            ),
            (
                "member, malformed, Unknown: the seat answers first",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Unknown,
                    seat: VoiceSeat::Malformed,
                    ..member
                },
                Err(VoiceModeRefusal::MalformedSeat),
            ),
            (
                "member, device, EncryptedOnly",
                VoiceAdmission {
                    mode: VoiceE2eeMode::EncryptedOnly,
                    seat: VoiceSeat::Device,
                    ..member
                },
                Ok(()),
            ),
            (
                "member, device, Unknown",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Unknown,
                    seat: VoiceSeat::Device,
                    ..member
                },
                Err(VoiceModeRefusal::UnknownMode),
            ),
            (
                "member, leg of a device, EncryptedOnly",
                VoiceAdmission {
                    mode: VoiceE2eeMode::EncryptedOnly,
                    seat: leg(true),
                    ..member
                },
                Ok(()),
            ),
            (
                "member, leg of a bare seat, EncryptedOnly",
                VoiceAdmission {
                    mode: VoiceE2eeMode::EncryptedOnly,
                    seat: leg(false),
                    ..member
                },
                Err(VoiceModeRefusal::DeviceRequired),
            ),
            (
                "member, leg of a bare seat, Automatic",
                VoiceAdmission {
                    seat: leg(false),
                    ..member
                },
                Ok(()),
            ),
            (
                "member, malformed, Automatic",
                VoiceAdmission {
                    seat: VoiceSeat::Malformed,
                    ..member
                },
                Err(VoiceModeRefusal::MalformedSeat),
            ),
            ("guest, everything in place", guest, Ok(())),
            (
                "guest, malformed",
                VoiceAdmission {
                    seat: VoiceSeat::Malformed,
                    ..guest
                },
                Err(VoiceModeRefusal::MalformedSeat),
            ),
            (
                "guest, Automatic",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Automatic,
                    ..guest
                },
                Err(VoiceModeRefusal::GuestChannelNotOpen),
            ),
            (
                "guest, EncryptedOnly",
                VoiceAdmission {
                    mode: VoiceE2eeMode::EncryptedOnly,
                    ..guest
                },
                Err(VoiceModeRefusal::GuestChannelNotOpen),
            ),
            (
                "guest, Unknown",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Unknown,
                    ..guest
                },
                Err(VoiceModeRefusal::UnknownMode),
            ),
            (
                "guest, device seat",
                VoiceAdmission {
                    seat: VoiceSeat::Device,
                    ..guest
                },
                Err(VoiceModeRefusal::GuestChannelNotOpen),
            ),
            (
                "guest, screen leg",
                VoiceAdmission {
                    seat: leg(false),
                    ..guest
                },
                Err(VoiceModeRefusal::GuestChannelNotOpen),
            ),
            (
                "guest, call group open",
                VoiceAdmission {
                    call_group_open: true,
                    ..guest
                },
                Err(VoiceModeRefusal::GuestChannelNotOpen),
            ),
            (
                "guest, channel toggle off",
                VoiceAdmission {
                    channel_allows_guests: false,
                    ..guest
                },
                Err(VoiceModeRefusal::GuestsOffHere),
            ),
            (
                "guest, server or feature off",
                VoiceAdmission {
                    guests_admissible: false,
                    ..guest
                },
                Err(VoiceModeRefusal::GuestsOffHere),
            ),
            (
                "guest, not Open and toggle off: the mode answers first",
                VoiceAdmission {
                    mode: VoiceE2eeMode::Automatic,
                    channel_allows_guests: false,
                    guests_admissible: false,
                    ..guest
                },
                Err(VoiceModeRefusal::GuestChannelNotOpen),
            ),
        ];

        for (name, facts, expected) in rows {
            assert_eq!(voice_mode_admits(&facts), expected, "{name}");
        }
    }

    fn open_with_guests() -> VoiceInformation {
        stored(None, false, Some(VoiceE2eeMode::Open), Some(true))
    }

    struct Knobs {
        voice: Option<VoiceInformation>,
        nsfw: bool,
        protected: bool,
        server: &'static str,
    }

    impl Knobs {
        fn joinable() -> Knobs {
            Knobs {
                voice: Some(open_with_guests()),
                nsfw: false,
                protected: false,
                server: "S",
            }
        }
    }

    fn text_channel(knobs: Knobs) -> Channel {
        let mut channel: Channel = serde_json::from_value(serde_json::json!({
            "channel_type": "TextChannel",
            "_id": "C",
            "server": "S",
            "name": "calls",
        }))
        .expect("a text channel");

        match &mut channel {
            Channel::TextChannel {
                voice,
                nsfw,
                protected,
                server,
                ..
            } => {
                *voice = knobs.voice;
                *nsfw = knobs.nsfw;
                *protected = knobs.protected;
                *server = knobs.server.to_string();
            }
            _ => panic!("not a text channel"),
        }

        channel
    }

    fn group_channel(settings: Option<VoiceInformation>) -> Channel {
        let mut channel: Channel = serde_json::from_value(serde_json::json!({
            "channel_type": "Group",
            "_id": "G",
            "name": "group",
            "owner": "U",
            "recipients": ["U"],
        }))
        .expect("a group");

        match &mut channel {
            Channel::Group { voice, .. } => *voice = settings,
            _ => panic!("not a group"),
        }

        channel
    }

    fn guest_server(allow_guests: bool, nsfw: bool) -> Server {
        let mut server: Server = serde_json::from_value(serde_json::json!({
            "_id": "S",
            "owner": "U",
            "name": "server",
            "channels": ["C"],
            "default_permissions": 0,
        }))
        .expect("a server");

        server.allow_guests = allow_guests;
        server.nsfw = nsfw;
        server
    }

    #[test]
    fn a_channel_takes_guest_calls_only_with_every_setting_in_place() {
        let with_voice = |voice| Knobs {
            voice,
            ..Knobs::joinable()
        };

        let rows = [
            ("everything in place", Knobs::joinable(), true),
            (
                "with a user limit",
                with_voice(Some(stored(
                    Some(5),
                    false,
                    Some(VoiceE2eeMode::Open),
                    Some(true),
                ))),
                true,
            ),
            ("no voice settings", with_voice(None), false),
            (
                "calls turned off",
                with_voice(Some(stored(
                    None,
                    true,
                    Some(VoiceE2eeMode::Open),
                    Some(true),
                ))),
                false,
            ),
            (
                "no mode stored",
                with_voice(Some(stored(None, false, None, Some(true)))),
                false,
            ),
            (
                "Automatic",
                with_voice(Some(stored(
                    None,
                    false,
                    Some(VoiceE2eeMode::Automatic),
                    Some(true),
                ))),
                false,
            ),
            (
                "EncryptedOnly",
                with_voice(Some(stored(
                    None,
                    false,
                    Some(VoiceE2eeMode::EncryptedOnly),
                    Some(true),
                ))),
                false,
            ),
            (
                "Unknown",
                with_voice(Some(stored(
                    None,
                    false,
                    Some(VoiceE2eeMode::Unknown),
                    Some(true),
                ))),
                false,
            ),
            (
                "Open, toggle absent",
                with_voice(Some(stored(None, false, Some(VoiceE2eeMode::Open), None))),
                false,
            ),
            (
                "Open, toggle false",
                with_voice(Some(stored(
                    None,
                    false,
                    Some(VoiceE2eeMode::Open),
                    Some(false),
                ))),
                false,
            ),
            (
                "mature channel",
                Knobs {
                    nsfw: true,
                    ..Knobs::joinable()
                },
                false,
            ),
            (
                "protected channel",
                Knobs {
                    protected: true,
                    ..Knobs::joinable()
                },
                false,
            ),
        ];

        for (name, knobs, expected) in rows {
            assert_eq!(
                channel_takes_guest_calls(&text_channel(knobs)),
                expected,
                "{name}"
            );
        }

        assert!(
            !channel_takes_guest_calls(&group_channel(Some(open_with_guests()))),
            "a group is never a guest call channel"
        );
        assert!(!channel_takes_guest_calls(&group_channel(None)));
    }

    #[test]
    fn guest_voice_joinable_needs_the_channel_the_server_and_the_feature() {
        let channel = text_channel(Knobs::joinable());
        let server = guest_server(true, false);

        assert!(guest_voice_joinable(&channel, &server, true, None));
        assert!(guest_voice_joinable(&channel, &server, true, Some("")));
        assert!(guest_voice_joinable(&channel, &server, true, Some("OTHER")));

        // Each line flips one condition of the row above.
        assert!(
            !guest_voice_joinable(&channel, &server, false, None),
            "feature off"
        );
        assert!(
            !guest_voice_joinable(&channel, &guest_server(false, false), true, None),
            "server does not take guests"
        );
        assert!(
            !guest_voice_joinable(&channel, &guest_server(true, true), true, None),
            "mature server"
        );
        assert!(
            !guest_voice_joinable(&channel, &server, true, Some("S")),
            "the Welcome server"
        );
        assert!(
            !guest_voice_joinable(
                &text_channel(Knobs {
                    server: "ELSEWHERE",
                    ..Knobs::joinable()
                }),
                &server,
                true,
                None
            ),
            "a channel of another server"
        );
        assert!(
            !guest_voice_joinable(
                &group_channel(Some(open_with_guests())),
                &server,
                true,
                None
            ),
            "a group"
        );

        let channel_rows = [
            (
                "mature channel",
                Knobs {
                    nsfw: true,
                    ..Knobs::joinable()
                },
            ),
            (
                "protected channel",
                Knobs {
                    protected: true,
                    ..Knobs::joinable()
                },
            ),
            (
                "no voice settings",
                Knobs {
                    voice: None,
                    ..Knobs::joinable()
                },
            ),
            (
                "calls turned off",
                Knobs {
                    voice: Some(stored(None, true, Some(VoiceE2eeMode::Open), Some(true))),
                    ..Knobs::joinable()
                },
            ),
            (
                "Automatic",
                Knobs {
                    voice: Some(stored(None, false, None, Some(true))),
                    ..Knobs::joinable()
                },
            ),
            (
                "EncryptedOnly",
                Knobs {
                    voice: Some(stored(
                        None,
                        false,
                        Some(VoiceE2eeMode::EncryptedOnly),
                        Some(true),
                    )),
                    ..Knobs::joinable()
                },
            ),
            (
                "Unknown",
                Knobs {
                    voice: Some(stored(
                        None,
                        false,
                        Some(VoiceE2eeMode::Unknown),
                        Some(true),
                    )),
                    ..Knobs::joinable()
                },
            ),
            (
                "channel toggle absent",
                Knobs {
                    voice: Some(stored(None, false, Some(VoiceE2eeMode::Open), None)),
                    ..Knobs::joinable()
                },
            ),
            (
                "channel toggle false",
                Knobs {
                    voice: Some(stored(None, false, Some(VoiceE2eeMode::Open), Some(false))),
                    ..Knobs::joinable()
                },
            ),
        ];

        for (name, knobs) in channel_rows {
            assert!(
                !guest_voice_joinable(&text_channel(knobs), &server, true, None),
                "{name}"
            );
        }
    }

    /// Stored settings as a write leaves them, one per mode a channel can
    /// be read with and keep through an old app's edit
    fn kept_settings() -> Vec<(Option<VoiceE2eeMode>, Option<bool>)> {
        vec![
            (None, None),
            (Some(VoiceE2eeMode::Open), None),
            (Some(VoiceE2eeMode::Open), Some(true)),
            (Some(VoiceE2eeMode::EncryptedOnly), None),
        ]
    }

    #[test]
    fn a_body_from_an_old_app_replaces_the_old_keys_and_keeps_the_mode() {
        // What apps from before the mode existed send, and then some.
        let bodies = [
            body(None, None, None, None),
            body(None, Some(true), None, None),
            body(Some(5), None, None, None),
            body(None, Some(false), None, None),
            body(Some(5), Some(true), None, None),
            body(Some(7), Some(false), None, None),
        ];

        let mut rows = 0;

        for edit in &bodies {
            // The whole-object replace these bodies got before the mode
            // existed: both keys come from the body alone.
            let replaced_max_users = edit.max_users;
            let replaced_disabled = edit.disabled.unwrap_or(false);

            // No stored voice at all: the body makes it a voice channel.
            assert_eq!(
                merge_voice_edit(None, Some(edit), false),
                Ok(stored(replaced_max_users, replaced_disabled, None, None)),
                "no stored voice, {edit:?}"
            );

            for (mode, guests) in kept_settings() {
                for stored_max_users in [None, Some(9)] {
                    for stored_disabled in [false, true] {
                        let before = stored(stored_max_users, stored_disabled, mode, guests);

                        assert_eq!(
                            merge_voice_edit(Some(&before), Some(edit), false),
                            Ok(stored(replaced_max_users, replaced_disabled, mode, guests)),
                            "{before:?} with {edit:?}"
                        );
                        rows += 1;
                    }
                }
            }
        }

        assert_eq!(rows, 6 * 4 * 2 * 2);
    }

    #[test]
    fn a_body_with_a_new_key_keeps_every_key_it_leaves_out() {
        use v0::VoiceE2eeMode as Sent;
        use VoiceE2eeMode::{EncryptedOnly, Open, Unknown};

        let plain = stored(Some(5), true, None, None);
        let open = stored(Some(5), true, Some(Open), None);
        let open_guests = stored(Some(5), true, Some(Open), Some(true));
        let encrypted = stored(Some(5), true, Some(EncryptedOnly), None);
        let unknown = stored(None, false, Some(Unknown), None);

        let rows = [
            (
                "set EncryptedOnly",
                Some(&plain),
                body(None, None, Some(Sent::EncryptedOnly), None),
                Ok(stored(Some(5), true, Some(EncryptedOnly), None)),
            ),
            (
                "guests on in an Open channel",
                Some(&open),
                body(None, None, None, Some(true)),
                Ok(stored(Some(5), true, Some(Open), Some(true))),
            ),
            (
                "Open with guests in one body",
                Some(&plain),
                body(None, None, Some(Sent::Open), Some(true)),
                Ok(stored(Some(5), true, Some(Open), Some(true))),
            ),
            (
                "Automatic sent on an Automatic channel",
                Some(&plain),
                body(None, None, Some(Sent::Automatic), None),
                Ok(stored(Some(5), true, None, None)),
            ),
            (
                "back to Automatic from EncryptedOnly",
                Some(&encrypted),
                body(None, None, Some(Sent::Automatic), None),
                Ok(stored(Some(5), true, None, None)),
            ),
            (
                "set Open keeps guests off",
                Some(&encrypted),
                body(None, None, Some(Sent::Open), None),
                Ok(stored(Some(5), true, Some(Open), None)),
            ),
            (
                "Open sent again keeps the guests",
                Some(&open_guests),
                body(None, None, Some(Sent::Open), None),
                Ok(stored(Some(5), true, Some(Open), Some(true))),
            ),
            (
                "guests off",
                Some(&open_guests),
                body(None, None, None, Some(false)),
                Ok(stored(Some(5), true, Some(Open), None)),
            ),
            (
                "guests off where they never were on",
                Some(&plain),
                body(None, None, None, Some(false)),
                Ok(stored(Some(5), true, None, None)),
            ),
            (
                "leaving Open for Automatic drops the guests",
                Some(&open_guests),
                body(None, None, Some(Sent::Automatic), None),
                Ok(stored(Some(5), true, None, None)),
            ),
            (
                "leaving Open for EncryptedOnly drops the guests",
                Some(&open_guests),
                body(None, None, Some(Sent::EncryptedOnly), None),
                Ok(stored(Some(5), true, Some(EncryptedOnly), None)),
            ),
            (
                "leaving Open with guests false named",
                Some(&open_guests),
                body(None, None, Some(Sent::EncryptedOnly), Some(false)),
                Ok(stored(Some(5), true, Some(EncryptedOnly), None)),
            ),
            (
                "new key and old keys together: the body wins",
                Some(&plain),
                body(Some(8), Some(false), Some(Sent::EncryptedOnly), None),
                Ok(stored(Some(8), false, Some(EncryptedOnly), None)),
            ),
            (
                "new key with only disabled",
                Some(&plain),
                body(None, Some(false), Some(Sent::EncryptedOnly), None),
                Ok(stored(Some(5), false, Some(EncryptedOnly), None)),
            ),
            (
                "a mode on a channel with no voice yet",
                None,
                body(None, None, Some(Sent::EncryptedOnly), None),
                Ok(stored(None, false, Some(EncryptedOnly), None)),
            ),
            (
                "Open with guests on a channel with no voice yet",
                None,
                body(Some(3), None, Some(Sent::Open), Some(true)),
                Ok(stored(Some(3), false, Some(Open), Some(true))),
            ),
            (
                "guests without Open",
                Some(&plain),
                body(None, None, None, Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
            (
                "guests on a channel with no voice yet",
                None,
                body(None, None, None, Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
            (
                "guests in an EncryptedOnly channel",
                Some(&encrypted),
                body(None, None, None, Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
            (
                "guests while leaving Open",
                Some(&open_guests),
                body(None, None, Some(Sent::EncryptedOnly), Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
            (
                "guests with Automatic named",
                Some(&open),
                body(None, None, Some(Sent::Automatic), Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
            (
                "Unknown named",
                Some(&plain),
                body(None, None, Some(Sent::Unknown), None),
                Err(VoiceEditRefusal::UnknownMode),
            ),
            (
                "Unknown named on a channel with no voice yet",
                None,
                body(None, None, Some(Sent::Unknown), None),
                Err(VoiceEditRefusal::UnknownMode),
            ),
            (
                "Unknown named with guests",
                Some(&open),
                body(None, None, Some(Sent::Unknown), Some(true)),
                Err(VoiceEditRefusal::UnknownMode),
            ),
            (
                "Unknown named over a stored Unknown",
                Some(&unknown),
                body(None, None, Some(Sent::Unknown), None),
                Err(VoiceEditRefusal::UnknownMode),
            ),
        ];

        for (name, before, edit, expected) in rows {
            assert_eq!(
                merge_voice_edit(before, Some(&edit), false),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn a_stored_guest_setting_beside_another_mode_is_never_picked_up() {
        // Not a shape a write leaves, but one a hand-edited row could have.
        let stray = stored(None, false, None, Some(true));

        assert_eq!(
            merge_voice_edit(
                Some(&stray),
                Some(&body(None, None, Some(v0::VoiceE2eeMode::Open), None)),
                false
            ),
            Ok(stored(None, false, Some(VoiceE2eeMode::Open), None))
        );
        assert_eq!(
            merge_voice_edit(Some(&stray), Some(&body(None, None, None, None)), false),
            Ok(stored(None, false, None, None))
        );
    }

    #[test]
    fn clearing_the_user_limit() {
        use VoiceE2eeMode::{EncryptedOnly, Open};

        let open_guests = stored(Some(5), true, Some(Open), Some(true));

        // Alone: only the limit goes.
        assert_eq!(
            merge_voice_edit(Some(&open_guests), None, true),
            Ok(stored(None, true, Some(Open), Some(true)))
        );
        assert_eq!(
            merge_voice_edit(Some(&stored(None, false, None, None)), None, true),
            Ok(stored(None, false, None, None))
        );
        assert_eq!(
            merge_voice_edit(None, None, true),
            Ok(VoiceInformation::default())
        );

        // With a body it is a merge even when the body has no new key:
        // `disabled` left out keeps its stored value.
        assert_eq!(
            merge_voice_edit(
                Some(&open_guests),
                Some(&body(None, None, None, None)),
                true
            ),
            Ok(stored(None, true, Some(Open), Some(true)))
        );
        assert_eq!(
            merge_voice_edit(
                Some(&open_guests),
                Some(&body(None, Some(false), None, None)),
                true
            ),
            Ok(stored(None, false, Some(Open), Some(true)))
        );
        assert_eq!(
            merge_voice_edit(
                Some(&open_guests),
                Some(&body(
                    None,
                    None,
                    Some(v0::VoiceE2eeMode::EncryptedOnly),
                    None
                )),
                true
            ),
            Ok(stored(None, true, Some(EncryptedOnly), None))
        );

        // Never together with a new limit, whatever else the body holds.
        for edit in [
            body(Some(3), None, None, None),
            body(Some(3), Some(true), None, None),
            body(Some(3), None, Some(v0::VoiceE2eeMode::Open), Some(true)),
            body(Some(3), None, Some(v0::VoiceE2eeMode::Unknown), None),
            body(Some(3), None, None, Some(true)),
        ] {
            assert_eq!(
                merge_voice_edit(Some(&open_guests), Some(&edit), true),
                Err(VoiceEditRefusal::MaxUsersConflict),
                "{edit:?}"
            );
            assert_eq!(
                merge_voice_edit(None, Some(&edit), true),
                Err(VoiceEditRefusal::MaxUsersConflict),
                "no stored voice, {edit:?}"
            );
        }

        // The other refusals still answer in a clearing edit.
        assert_eq!(
            merge_voice_edit(
                Some(&open_guests),
                Some(&body(None, None, Some(v0::VoiceE2eeMode::Unknown), None)),
                true
            ),
            Err(VoiceEditRefusal::UnknownMode)
        );
        assert_eq!(
            merge_voice_edit(
                Some(&stored(Some(5), false, None, None)),
                Some(&body(None, None, None, Some(true))),
                true
            ),
            Err(VoiceEditRefusal::GuestsNeedOpen)
        );
    }

    #[test]
    fn a_stored_unknown_mode_only_gives_way_to_automatic() {
        use v0::VoiceE2eeMode as Sent;
        use VoiceE2eeMode::Unknown;

        let unknown = stored(Some(5), true, Some(Unknown), None);

        // Bodies from an old app would write the settings back whole.
        for edit in [
            body(None, None, None, None),
            body(None, Some(true), None, None),
            body(Some(5), None, None, None),
            body(Some(7), Some(false), None, None),
        ] {
            assert_eq!(
                merge_voice_edit(Some(&unknown), Some(&edit), false),
                Err(VoiceEditRefusal::StoredModeUnknown),
                "{edit:?}"
            );
        }

        // Naming Automatic is the one way out: the mode key goes, and the
        // limit and the switch stay as stored.
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(None, None, Some(Sent::Automatic), None)),
                false
            ),
            Ok(stored(Some(5), true, None, None))
        );

        // The other keys of that body merge as in any edit.
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(Some(8), Some(false), Some(Sent::Automatic), None)),
                false
            ),
            Ok(stored(Some(8), false, None, None))
        );
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(None, None, Some(Sent::Automatic), Some(false))),
                false
            ),
            Ok(stored(Some(5), true, None, None))
        );
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(None, None, Some(Sent::Automatic), None)),
                true
            ),
            Ok(stored(None, true, None, None))
        );

        // Guests still need Open, and a new limit beside a clear is still
        // refused first.
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(None, None, Some(Sent::Automatic), Some(true))),
                false
            ),
            Err(VoiceEditRefusal::GuestsNeedOpen)
        );
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(Some(3), None, Some(Sent::Automatic), None)),
                true
            ),
            Err(VoiceEditRefusal::MaxUsersConflict)
        );

        // Every other edit is refused: another mode named (what the stored
        // one asks for is not known, so nothing says the change is safe),
        // the guest toggle either way, clearing the limit alone, and
        // clearing it with a body.
        let stray = stored(None, false, Some(Unknown), Some(true));
        let refused = [
            (&unknown, Some(body(None, None, Some(Sent::Open), None)), false),
            (
                &unknown,
                Some(body(None, None, Some(Sent::Open), Some(true))),
                false,
            ),
            (
                &unknown,
                Some(body(None, None, Some(Sent::EncryptedOnly), None)),
                false,
            ),
            (
                &unknown,
                Some(body(Some(8), Some(false), Some(Sent::EncryptedOnly), None)),
                false,
            ),
            (&unknown, Some(body(None, None, Some(Sent::Open), None)), true),
            (&stray, Some(body(None, None, Some(Sent::Open), None)), false),
            (&unknown, Some(body(None, None, None, Some(false))), false),
            (&unknown, Some(body(None, None, None, Some(true))), false),
            (&unknown, Some(body(Some(3), None, None, Some(false))), false),
            (&unknown, None, true),
            (&unknown, Some(body(None, None, None, None)), true),
            (&unknown, Some(body(None, Some(false), None, None)), true),
            (&unknown, Some(body(None, None, None, Some(false))), true),
            (&stray, Some(body(None, None, None, Some(false))), false),
            (&stray, None, true),
        ];

        for (before, edit, clear_max_users) in &refused {
            assert_eq!(
                merge_voice_edit(Some(*before), edit.as_ref(), *clear_max_users),
                Err(VoiceEditRefusal::StoredModeUnknown),
                "{before:?} with {edit:?}, clear {clear_max_users}"
            );
        }

        // The two refusals that answer before it still do.
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(Some(3), None, None, None)),
                true
            ),
            Err(VoiceEditRefusal::MaxUsersConflict)
        );
        assert_eq!(
            merge_voice_edit(
                Some(&unknown),
                Some(&body(None, None, Some(v0::VoiceE2eeMode::Unknown), None)),
                false
            ),
            Err(VoiceEditRefusal::UnknownMode)
        );

        // Asking with nothing to change is a read, and stays one.
        assert_eq!(
            merge_voice_edit(Some(&unknown), None, false),
            Ok(stored(Some(5), true, Some(Unknown), None))
        );
    }

    #[test]
    fn old_app_bodies_on_an_encrypted_only_channel_written_out() {
        let before = stored(Some(9), true, Some(VoiceE2eeMode::EncryptedOnly), None);

        // `{}`: the limit goes and calls come back on, as they always did.
        assert_eq!(
            merge_voice_edit(
                Some(&before),
                Some(&v0::DataEditVoiceInformation {
                    max_users: None,
                    disabled: None,
                    e2ee_mode: None,
                    allow_guests: None,
                }),
                false
            ),
            Ok(VoiceInformation {
                max_users: None,
                disabled: false,
                e2ee_mode: Some(VoiceE2eeMode::EncryptedOnly),
                allow_guests: None,
            })
        );

        // `{"disabled":true}`: the limit goes, calls stay off.
        assert_eq!(
            merge_voice_edit(
                Some(&before),
                Some(&v0::DataEditVoiceInformation {
                    max_users: None,
                    disabled: Some(true),
                    e2ee_mode: None,
                    allow_guests: None,
                }),
                false
            ),
            Ok(VoiceInformation {
                max_users: None,
                disabled: true,
                e2ee_mode: Some(VoiceE2eeMode::EncryptedOnly),
                allow_guests: None,
            })
        );

        // `{"max_users":5}`: the limit is replaced and calls come back on.
        assert_eq!(
            merge_voice_edit(
                Some(&before),
                Some(&v0::DataEditVoiceInformation {
                    max_users: Some(5),
                    disabled: None,
                    e2ee_mode: None,
                    allow_guests: None,
                }),
                false
            ),
            Ok(VoiceInformation {
                max_users: Some(5),
                disabled: false,
                e2ee_mode: Some(VoiceE2eeMode::EncryptedOnly),
                allow_guests: None,
            })
        );
    }

    #[test]
    fn a_merged_edit_is_judged_by_its_result() {
        use v0::VoiceE2eeMode as Sent;
        use VoiceE2eeMode::{EncryptedOnly, Open};

        let sends = |mode| body(None, None, Some(mode), None);

        // Automatic sent to an Automatic channel changes nothing.
        let automatic = stored(Some(5), true, None, None);
        let after = merge_voice_edit(Some(&automatic), Some(&sends(Sent::Automatic)), false)
            .expect("Automatic on Automatic");
        assert_eq!(after, automatic);
        assert!(!voice_edit_needs_mode_feature(
            Some(&automatic),
            Some(&after)
        ));
        assert!(!voice_edit_weakens(Some(&automatic), Some(&after)));

        // EncryptedOnly back to Automatic: the key is gone, no feature
        // needed, and it weakens.
        let encrypted = stored(Some(5), true, Some(EncryptedOnly), None);
        let after = merge_voice_edit(Some(&encrypted), Some(&sends(Sent::Automatic)), false)
            .expect("Automatic on EncryptedOnly");
        assert_eq!(after.e2ee_mode, None);
        assert_eq!(after, stored(Some(5), true, None, None));
        assert!(!voice_edit_needs_mode_feature(
            Some(&encrypted),
            Some(&after)
        ));
        assert!(voice_edit_weakens(Some(&encrypted), Some(&after)));

        // EncryptedOnly to Open needs the feature (and weakens).
        let after = merge_voice_edit(Some(&encrypted), Some(&sends(Sent::Open)), false)
            .expect("Open on EncryptedOnly");
        assert_eq!(after.e2ee_mode, Some(Open));
        assert!(voice_edit_needs_mode_feature(
            Some(&encrypted),
            Some(&after)
        ));
        assert!(voice_edit_weakens(Some(&encrypted), Some(&after)));

        // Automatic to EncryptedOnly needs the feature and does not weaken.
        let after = merge_voice_edit(Some(&automatic), Some(&sends(Sent::EncryptedOnly)), false)
            .expect("EncryptedOnly on Automatic");
        assert_eq!(after.e2ee_mode, Some(EncryptedOnly));
        assert!(voice_edit_needs_mode_feature(
            Some(&automatic),
            Some(&after)
        ));
        assert!(!voice_edit_weakens(Some(&automatic), Some(&after)));

        // The same from a channel with no voice settings yet.
        let after = merge_voice_edit(None, Some(&sends(Sent::EncryptedOnly)), false)
            .expect("EncryptedOnly on no voice");
        assert!(voice_edit_needs_mode_feature(None, Some(&after)));
        assert!(!voice_edit_weakens(None, Some(&after)));

        // Unknown back to Automatic: the key is gone, no feature needed,
        // and it weakens.
        let unknown = stored(Some(5), true, Some(VoiceE2eeMode::Unknown), None);
        let after = merge_voice_edit(Some(&unknown), Some(&sends(Sent::Automatic)), false)
            .expect("Automatic on Unknown");
        assert_eq!(after, stored(Some(5), true, None, None));
        assert!(!voice_edit_needs_mode_feature(Some(&unknown), Some(&after)));
        assert!(voice_edit_weakens(Some(&unknown), Some(&after)));
    }

    #[test]
    fn the_constructor_refuses_a_guest_wherever_guests_are_closed() {
        let clean = text_channel(Knobs::joinable());
        let server = guest_server(true, false);

        fn judge(
            channel: &Channel,
            server: Option<&Server>,
            guests_enabled: bool,
            welcome: Option<&str>,
        ) -> Result<(), VoiceModeRefusal> {
            voice_mode_admits(&VoiceAdmission::for_channel(
                channel,
                server,
                guests_enabled,
                welcome,
                true,
                VoiceSeat::Bare,
                false,
            ))
        }

        assert_eq!(judge(&clean, Some(&server), true, None), Ok(()));
        assert_eq!(judge(&clean, Some(&server), true, Some("OTHER")), Ok(()));

        let off_here = Err(VoiceModeRefusal::GuestsOffHere);

        let channels = [
            (
                "mature channel",
                Knobs {
                    nsfw: true,
                    ..Knobs::joinable()
                },
            ),
            (
                "protected channel",
                Knobs {
                    protected: true,
                    ..Knobs::joinable()
                },
            ),
            (
                "calls turned off",
                Knobs {
                    voice: Some(stored(None, true, Some(VoiceE2eeMode::Open), Some(true))),
                    ..Knobs::joinable()
                },
            ),
            (
                "channel toggle off",
                Knobs {
                    voice: Some(stored(None, false, Some(VoiceE2eeMode::Open), None)),
                    ..Knobs::joinable()
                },
            ),
            (
                "a channel of another server",
                Knobs {
                    server: "ELSEWHERE",
                    ..Knobs::joinable()
                },
            ),
        ];

        for (name, knobs) in channels {
            assert_eq!(
                judge(&text_channel(knobs), Some(&server), true, None),
                off_here,
                "{name}"
            );
        }

        assert_eq!(
            judge(&clean, Some(&server), true, Some("S")),
            off_here,
            "the Welcome server"
        );
        assert_eq!(
            judge(&clean, Some(&guest_server(true, true)), true, None),
            off_here,
            "mature server"
        );
        assert_eq!(
            judge(&clean, Some(&guest_server(false, false)), true, None),
            off_here,
            "server does not take guests"
        );
        assert_eq!(
            judge(&clean, Some(&server), false, None),
            off_here,
            "feature off"
        );
        assert_eq!(judge(&clean, None, true, None), off_here, "no server");

        // A channel that is not Open answers with the other refusal.
        let encrypted = text_channel(Knobs {
            voice: Some(stored(
                None,
                false,
                Some(VoiceE2eeMode::EncryptedOnly),
                None,
            )),
            ..Knobs::joinable()
        });
        assert_eq!(
            judge(&encrypted, Some(&server), true, None),
            Err(VoiceModeRefusal::GuestChannelNotOpen)
        );
    }

    #[test]
    fn the_constructor_reads_the_stored_mode_and_passes_the_rest_through() {
        let server = guest_server(true, false);
        let clean = text_channel(Knobs::joinable());

        assert_eq!(
            VoiceAdmission::for_channel(
                &clean,
                Some(&server),
                true,
                None,
                true,
                VoiceSeat::Bare,
                false
            ),
            VoiceAdmission {
                mode: VoiceE2eeMode::Open,
                channel_allows_guests: true,
                guests_admissible: true,
                is_guest: true,
                seat: VoiceSeat::Bare,
                call_group_open: false,
            }
        );

        // The mode of a channel with calls turned off is still its mode,
        // and a member's facts carry no guest admission by accident.
        let off = text_channel(Knobs {
            voice: Some(stored(
                None,
                true,
                Some(VoiceE2eeMode::EncryptedOnly),
                None,
            )),
            ..Knobs::joinable()
        });
        assert_eq!(
            VoiceAdmission::for_channel(&off, None, true, None, false, VoiceSeat::Device, true),
            VoiceAdmission {
                mode: VoiceE2eeMode::EncryptedOnly,
                channel_allows_guests: false,
                guests_admissible: false,
                is_guest: false,
                seat: VoiceSeat::Device,
                call_group_open: true,
            }
        );

        // A group has no mode.
        assert_eq!(
            VoiceAdmission::for_channel(
                &group_channel(Some(open_with_guests())),
                Some(&server),
                true,
                None,
                true,
                VoiceSeat::Bare,
                false
            )
            .mode,
            VoiceE2eeMode::Automatic
        );
    }

    #[test]
    fn no_body_and_nothing_to_clear_answers_the_stored_settings_normalized() {
        use VoiceE2eeMode::{Automatic, EncryptedOnly, Open, Unknown};

        assert_eq!(
            merge_voice_edit(None, None, false),
            Ok(VoiceInformation::default())
        );

        let rows = [
            (
                stored(Some(5), true, Some(Open), Some(true)),
                stored(Some(5), true, Some(Open), Some(true)),
            ),
            (
                stored(Some(5), false, Some(Automatic), Some(false)),
                stored(Some(5), false, None, None),
            ),
            (
                stored(None, false, Some(EncryptedOnly), Some(true)),
                stored(None, false, Some(EncryptedOnly), None),
            ),
            (
                stored(None, false, Some(Open), Some(false)),
                stored(None, false, Some(Open), None),
            ),
            (
                stored(None, true, Some(Unknown), None),
                stored(None, true, Some(Unknown), None),
            ),
        ];

        for (before, expected) in rows {
            assert_eq!(
                merge_voice_edit(Some(&before), None, false),
                Ok(expected),
                "{before:?}"
            );
        }
    }

    #[test]
    fn the_merge_never_answers_a_form_a_write_must_not_store() {
        let sent_modes = [
            None,
            Some(v0::VoiceE2eeMode::Automatic),
            Some(v0::VoiceE2eeMode::Open),
            Some(v0::VoiceE2eeMode::EncryptedOnly),
            Some(v0::VoiceE2eeMode::Unknown),
        ];
        let toggles = [None, Some(false), Some(true)];

        let mut stored_forms = vec![None];
        for mode in [None, Some(MODES[0]), Some(MODES[1]), Some(MODES[2]), Some(MODES[3])] {
            for guests in toggles {
                stored_forms.push(Some(stored(Some(4), true, mode, guests)));
            }
        }

        let mut answers = 0;
        let mut clears = 0;

        for before in &stored_forms {
            // Clearing the limit with no body never carries Unknown either.
            if let Ok(after) = merge_voice_edit(before.as_ref(), None, true) {
                assert_ne!(
                    after.e2ee_mode,
                    Some(VoiceE2eeMode::Unknown),
                    "{before:?}, clear alone"
                );
                assert_eq!(after.max_users, None, "{before:?}, clear alone");
                clears += 1;
            }

            for sent_mode in sent_modes {
                for sent_guests in toggles {
                    for clear_max_users in [false, true] {
                        let edit = body(None, None, sent_mode, sent_guests);
                        let Ok(after) =
                            merge_voice_edit(before.as_ref(), Some(&edit), clear_max_users)
                        else {
                            continue;
                        };

                        answers += 1;
                        let case = format!("{before:?} with {edit:?}, clear {clear_max_users}");

                        assert_ne!(after.e2ee_mode, Some(VoiceE2eeMode::Automatic), "{case}");
                        assert_ne!(after.allow_guests, Some(false), "{case}");
                        if after.allow_guests == Some(true) {
                            assert_eq!(after.e2ee_mode, Some(VoiceE2eeMode::Open), "{case}");
                        }

                        // No answer to a body ever carries Unknown: not
                        // set, and not written back either.
                        assert_ne!(after.e2ee_mode, Some(VoiceE2eeMode::Unknown), "{case}");

                        // Guests end up on only when asked for now or
                        // already on in an Open channel.
                        if after.allow_guests == Some(true) {
                            let were_on = before
                                .as_ref()
                                .map(|voice| {
                                    voice.e2ee_mode == Some(VoiceE2eeMode::Open)
                                        && voice.allow_guests == Some(true)
                                })
                                .unwrap_or(false);
                            assert!(sent_guests == Some(true) || were_on, "{case}");
                        }
                    }
                }
            }
        }

        assert!(answers > 100, "only {answers} edits were answered");
        // 16 stored forms, the three with a stored Unknown refused.
        assert_eq!(clears, 13);
    }

    #[test]
    fn new_voice_settings_are_normalized_or_refused() {
        use v0::VoiceE2eeMode as Sent;
        use VoiceE2eeMode::{EncryptedOnly, Open};

        let given = |max_users, disabled, e2ee_mode, allow_guests| v0::VoiceInformation {
            max_users,
            disabled,
            e2ee_mode,
            allow_guests,
        };

        let rows = [
            (
                "the default body",
                given(None, false, None, None),
                Ok(stored(None, false, None, None)),
            ),
            (
                "limit and off are copied",
                given(Some(5), true, None, None),
                Ok(stored(Some(5), true, None, None)),
            ),
            (
                "Automatic is left out",
                given(None, false, Some(Sent::Automatic), None),
                Ok(stored(None, false, None, None)),
            ),
            (
                "guests false is left out",
                given(None, false, Some(Sent::Automatic), Some(false)),
                Ok(stored(None, false, None, None)),
            ),
            (
                "Open",
                given(Some(2), false, Some(Sent::Open), None),
                Ok(stored(Some(2), false, Some(Open), None)),
            ),
            (
                "Open, guests false",
                given(None, false, Some(Sent::Open), Some(false)),
                Ok(stored(None, false, Some(Open), None)),
            ),
            (
                "Open with guests",
                given(None, true, Some(Sent::Open), Some(true)),
                Ok(stored(None, true, Some(Open), Some(true))),
            ),
            (
                "EncryptedOnly",
                given(None, false, Some(Sent::EncryptedOnly), None),
                Ok(stored(None, false, Some(EncryptedOnly), None)),
            ),
            (
                "EncryptedOnly, guests false",
                given(None, false, Some(Sent::EncryptedOnly), Some(false)),
                Ok(stored(None, false, Some(EncryptedOnly), None)),
            ),
            (
                "Unknown",
                given(None, false, Some(Sent::Unknown), None),
                Err(VoiceEditRefusal::UnknownMode),
            ),
            (
                "Unknown with guests",
                given(None, false, Some(Sent::Unknown), Some(true)),
                Err(VoiceEditRefusal::UnknownMode),
            ),
            (
                "guests with no mode",
                given(None, false, None, Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
            (
                "guests with Automatic",
                given(None, false, Some(Sent::Automatic), Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
            (
                "guests with EncryptedOnly",
                given(None, false, Some(Sent::EncryptedOnly), Some(true)),
                Err(VoiceEditRefusal::GuestsNeedOpen),
            ),
        ];

        for (name, voice, expected) in rows {
            assert_eq!(normalize_new_voice(&voice), expected, "{name}");
        }
    }

    /// The six settings a channel can be in for the two edit questions, in
    /// the order the tables below are written: not a voice channel,
    /// Automatic, Open, Open with guests, EncryptedOnly, Unknown
    fn edit_states() -> [Option<VoiceInformation>; 6] {
        [
            None,
            Some(stored(None, false, None, None)),
            Some(stored(None, false, Some(VoiceE2eeMode::Open), None)),
            Some(stored(None, false, Some(VoiceE2eeMode::Open), Some(true))),
            Some(stored(
                None,
                false,
                Some(VoiceE2eeMode::EncryptedOnly),
                None,
            )),
            Some(stored(None, false, Some(VoiceE2eeMode::Unknown), None)),
        ]
    }

    const STATE_NAMES: [&str; 6] = [
        "no voice",
        "Automatic",
        "Open",
        "Open with guests",
        "EncryptedOnly",
        "Unknown",
    ];

    #[test]
    fn an_edit_weakens_only_toward_open_automatic_or_guests() {
        const T: bool = true;
        const F: bool = false;

        // Row = before, column = after.
        let expected = [
            [F, F, T, T, F, F],
            [F, F, T, T, F, F],
            [F, F, F, T, F, F],
            [F, F, F, F, F, F],
            [F, T, T, T, F, F],
            [F, T, T, T, F, F],
        ];

        let states = edit_states();
        for (before, row) in expected.iter().enumerate() {
            for (after, weakens) in row.iter().enumerate() {
                assert_eq!(
                    voice_edit_weakens(states[before].as_ref(), states[after].as_ref()),
                    *weakens,
                    "{} to {}",
                    STATE_NAMES[before],
                    STATE_NAMES[after]
                );
            }
        }
    }

    #[test]
    fn an_edit_needs_the_mode_feature_only_for_a_new_mode_or_new_guests() {
        const T: bool = true;
        const F: bool = false;

        // Row = before, column = after.
        let expected = [
            [F, F, T, T, T, T],
            [F, F, T, T, T, T],
            [F, F, F, T, T, T],
            [F, F, F, F, T, T],
            [F, F, T, T, F, T],
            [F, F, T, T, T, F],
        ];

        let states = edit_states();
        for (before, row) in expected.iter().enumerate() {
            for (after, needs) in row.iter().enumerate() {
                assert_eq!(
                    voice_edit_needs_mode_feature(states[before].as_ref(), states[after].as_ref()),
                    *needs,
                    "{} to {}",
                    STATE_NAMES[before],
                    STATE_NAMES[after]
                );
            }
        }
    }

    #[test]
    fn the_edit_questions_ignore_the_limit_the_switch_and_a_stray_toggle() {
        use VoiceE2eeMode::{EncryptedOnly, Open};

        let before = stored(None, false, Some(EncryptedOnly), None);
        let after = stored(Some(5), true, Some(EncryptedOnly), None);
        assert!(!voice_edit_weakens(Some(&before), Some(&after)));
        assert!(!voice_edit_needs_mode_feature(Some(&before), Some(&after)));

        // Weakening is still weakening while calls are turned off.
        let off = stored(None, true, None, None);
        assert!(voice_edit_weakens(Some(&before), Some(&off)));
        assert!(!voice_edit_needs_mode_feature(Some(&before), Some(&off)));

        // A guest setting beside a mode other than Open counts as off.
        let stray = stored(None, false, Some(EncryptedOnly), Some(true));
        assert!(!voice_edit_weakens(Some(&before), Some(&stray)));
        assert!(!voice_edit_needs_mode_feature(Some(&before), Some(&stray)));

        let open = stored(None, false, Some(Open), None);
        let open_stray_false = stored(None, false, Some(Open), Some(false));
        assert!(!voice_edit_weakens(Some(&open), Some(&open_stray_false)));
        assert!(!voice_edit_needs_mode_feature(
            Some(&open),
            Some(&open_stray_false)
        ));
    }

    // ---- who may be in a call of a channel without a text chat ----

    const OWNER: &str = "01OWNER000000000000000000A";
    const MEMBER: &str = "01MEMBER00000000000000000B";
    const STRANGER: &str = "01STRANGER000000000000000C";

    /// The rule's answer, with every row readable
    async fn asked(
        db: &Database,
        user: &User,
        channel: &Channel,
    ) -> std::result::Result<(), VoiceModeRefusal> {
        refuse_call_outsider(db, user, channel)
            .await
            .expect("every row can be read")
    }

    fn person(id: &str, privileged: bool) -> User {
        User {
            id: id.to_string(),
            privileged,
            ..Default::default()
        }
    }

    /// The fixture channel "C" of server "S", with or without a text chat
    fn calls_channel(without_text: bool) -> Channel {
        calls_channel_in(without_text, Some(VoiceE2eeMode::EncryptedOnly))
    }

    /// The same channel with this stored mode, without guests
    fn calls_channel_in(without_text: bool, mode: Option<VoiceE2eeMode>) -> Channel {
        let mut channel = text_channel(Knobs {
            voice: Some(stored(None, false, mode, None)),
            ..Knobs::joinable()
        });
        match &mut channel {
            Channel::TextChannel { no_text, .. } => *no_text = without_text,
            _ => panic!("not a text channel"),
        }
        channel
    }

    /// Server "S", created and owned by `OWNER`, with `OWNER` and `MEMBER`
    /// as its members
    async fn insert_calls_server(db: &Database) {
        let mut server = guest_server(false, false);
        server.owner = OWNER.to_string();
        server.owner_is_creator = Some(true);
        db.insert_server(&server).await.expect("`Server`");
        for user in [OWNER, MEMBER] {
            db.insert_or_merge_member(&Member {
                id: MemberCompositeKey {
                    server: "S".to_string(),
                    user: user.to_string(),
                },
                ..Default::default()
            })
            .await
            .expect("`Member`");
        }
    }

    /// A channel that has a text chat, and a group, are left alone even for
    /// a staff stranger in a terminated server and with no server stored.
    /// Control: the `no_text: true` pattern widened to `no_text: _`
    #[tokio::test]
    async fn the_outsider_rule_does_nothing_elsewhere() {
        database_test!(|db| async move {
            let staff = person(STRANGER, true);
            for channel in [calls_channel(false), group_channel(None)] {
                assert_eq!(asked(&db, &staff, &channel).await, Ok(()));
            }

            insert_calls_server(&db).await;
            put_protection(&db, &protection("S", ServerProtectionState::Terminated)).await;
            for channel in [calls_channel(false), group_channel(None)] {
                assert_eq!(asked(&db, &staff, &channel).await, Ok(()));
            }
        });
    }

    /// Members are let in, strangers and staff are not; a staff account is
    /// let in only where it created and owns the server. Controls: the
    /// member read dropped; the staff check dropped
    #[tokio::test]
    async fn only_members_are_let_in_and_staff_are_not() {
        database_test!(|db| async move {
            let channel = calls_channel(true);
            assert_eq!(
                asked(&db, &person(MEMBER, false), &channel).await,
                Err(VoiceModeRefusal::CallOutsider),
                "the server is not stored"
            );

            insert_calls_server(&db).await;
            for (id, privileged, expected) in [
                (OWNER, false, Ok(())),
                (OWNER, true, Ok(())),
                (MEMBER, false, Ok(())),
                (MEMBER, true, Err(VoiceModeRefusal::CallOutsider)),
                (STRANGER, false, Err(VoiceModeRefusal::CallOutsider)),
                (STRANGER, true, Err(VoiceModeRefusal::CallOutsider)),
            ] {
                assert_eq!(
                    asked(&db, &person(id, privileged), &channel).await,
                    expected,
                    "{id}, staff: {privileged}"
                );
            }
        });
    }

    /// A channel without a text chat lets nobody in unless its stored mode is
    /// Encrypted-only, the server's creator and members included, and with no
    /// voice settings at all; the same modes do not matter where there is a
    /// text chat. Control: the mode rule dropped
    #[tokio::test]
    async fn a_channel_without_a_text_chat_must_be_encrypted_only() {
        database_test!(|db| async move {
            insert_calls_server(&db).await;
            let mut unset = calls_channel(true);
            match &mut unset {
                Channel::TextChannel { voice, .. } => *voice = None,
                _ => panic!("not a text channel"),
            }

            for (channel, expected) in [
                (
                    calls_channel_in(true, Some(VoiceE2eeMode::EncryptedOnly)),
                    Ok(()),
                ),
                (
                    calls_channel_in(true, None),
                    Err(VoiceModeRefusal::CallOutsider),
                ),
                (
                    calls_channel_in(true, Some(VoiceE2eeMode::Automatic)),
                    Err(VoiceModeRefusal::CallOutsider),
                ),
                (
                    calls_channel_in(true, Some(VoiceE2eeMode::Open)),
                    Err(VoiceModeRefusal::CallOutsider),
                ),
                (
                    calls_channel_in(true, Some(VoiceE2eeMode::Unknown)),
                    Err(VoiceModeRefusal::CallOutsider),
                ),
                (unset, Err(VoiceModeRefusal::CallOutsider)),
                (calls_channel_in(false, None), Ok(())),
                (
                    calls_channel_in(false, Some(VoiceE2eeMode::Automatic)),
                    Ok(()),
                ),
                (calls_channel_in(false, Some(VoiceE2eeMode::Open)), Ok(())),
                (
                    calls_channel_in(false, Some(VoiceE2eeMode::Unknown)),
                    Ok(()),
                ),
            ] {
                for user in [person(OWNER, false), person(MEMBER, false)] {
                    assert_eq!(
                        asked(&db, &user, &channel).await,
                        expected,
                        "{}: {channel:?}",
                        user.id
                    );
                }
            }
        });
    }

    /// Of the server's states only `Terminated` stops calls, also while the
    /// server is being deleted afterwards, and so does a deletion that is
    /// final; no row at all does not. Controls: the protection read dropped;
    /// `ending_is_final` not asked
    #[tokio::test]
    async fn calls_are_over_in_a_terminated_server() {
        use ServerProtectionState::*;

        database_test!(|db| async move {
            insert_calls_server(&db).await;
            let channel = calls_channel(true);
            let member = person(MEMBER, false);
            assert_eq!(asked(&db, &member, &channel).await, Ok(()));

            let over = || Err(VoiceModeRefusal::CallOutsider);
            for (state, ending_from, ending_is_final, expected) in [
                (Active, None, false, Ok(())),
                (Grace, None, false, Ok(())),
                (Frozen, None, false, Ok(())),
                (Expired, None, false, Ok(())),
                (Ending, None, false, Ok(())),
                (Ending, Some(Active), false, Ok(())),
                (Ending, Some(Active), true, over()),
                (Terminated, None, false, over()),
                (Ending, Some(Terminated), false, over()),
            ] {
                let row = ServerProtection {
                    ending_from,
                    ending_is_final,
                    ..protection("S", state)
                };
                put_protection(&db, &row).await;
                assert_eq!(
                    asked(&db, &member, &channel).await,
                    expected,
                    "{state:?} from {ending_from:?}, final: {ending_is_final}"
                );
            }
        });
    }

    /// A protection row that cannot be read is an error, not a yes, for a
    /// member who would be let in without one. It needs a broken stored document, which the
    /// Reference driver cannot hold. Control: the read's error ignored
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn an_unread_protection_row_is_an_error() {
        database_test!(|db| async move {
            insert_calls_server(&db).await;
            if let Database::MongoDb(mongo) = &db {
                mongo
                    .col::<bson::Document>("server_protections")
                    .insert_one(bson::doc! { "_id": "S", "state": "active" })
                    .await
                    .expect("a broken row");
                refuse_call_outsider(&db, &person(MEMBER, false), &calls_channel(true))
                    .await
                    .expect_err("the row does not decode");
            }
        });
    }
}
