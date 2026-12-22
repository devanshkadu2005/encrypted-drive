//! Spaces: folders with their own key, which the owner can share and take back.
//!
//! Only the owner writes; members read and search. Revoking someone starts a new epoch with a
//! fresh random key. Each new key also locks up the one before it, so whoever has the current
//! key can read everything older, and a revoked member can read nothing newer.
//!
//! The owner's copy of a key is encrypted under a secret from the keystore, and a member's copy
//! is wrapped to the member's public key with age. Anyone can wrap a key to a public key, so
//! the owner never accepts a key that arrived that way. Otherwise the server could pick it.
//!
//! A server restored from a backup may list people again whose access had ended. The owner's
//! device remembers who had access, takes it away again and starts a new epoch, so nothing is
//! uploaded under the old key.

use std::{collections::BTreeMap, fs, io::ErrorKind, path::PathBuf, str::FromStr};

use age::{pq, secrecy::ExposeSecret};
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    account::{Account, ask, valid_user},
    client::replace_file,
    crypto::{Key, MIN_PADDED, SpaceKey, derive, open, pad, random, seal},
    http::Http,
    manifest::Id,
};

/// The space every account starts with.
pub const MAIN: &str = "main";
const SEEN: &[u8] = b"device-spaces/v1";

/// The secrets of an account. They never change, and the server only has them encrypted.
#[derive(Serialize, Deserialize, Clone)]
pub struct Keystore {
    /// Private key that members' copies of space keys are wrapped to.
    identity: String,
    /// Encrypts the owner's copies.
    secret: Key,
}

impl Keystore {
    pub fn new() -> Self {
        let identity = pq::Identity::generate().to_string();
        Self {
            identity: identity.expose_secret().into(),
            secret: random(),
        }
    }

    fn identity(&self) -> Result<pq::Identity> {
        pq::Identity::from_str(&self.identity).map_err(|e| anyhow!("bad private key: {e}"))
    }

    pub fn public(&self) -> Result<String> {
        Ok(self.identity()?.to_public().to_string())
    }

    fn owner_key(&self) -> Key {
        derive(&self.secret, b"encrypted-drive/v1/own-spaces")
    }

    /// Encrypts what a device keeps on disk.
    pub(crate) fn device_key(&self) -> Key {
        derive(&self.secret, b"encrypted-drive/v1/device")
    }

    /// The same name always gives the same ID, so an account can't have two spaces of one name.
    fn space_id(&self, name: &str) -> Id {
        let key = derive(&self.secret, b"encrypted-drive/v1/space-ids");
        let hash = blake3::keyed_hash(&key, name.as_bytes());
        hash.as_bytes()[..16].try_into().expect("16 of 32 bytes")
    }
}

impl Default for Keystore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Member {
    pub user: String,
    pub public: String,
}

impl Member {
    /// A short form of the public key, for two people to compare. If the codes match, the
    /// server has not slipped in a key of its own.
    pub fn code(&self) -> String {
        let text = format!("encrypted-drive/v1/code {} {}", self.user, self.public);
        let hash = blake3::hash(text.as_bytes()).to_hex();
        let groups: Vec<_> = (0..5).map(|i| &hash[i * 4..i * 4 + 4]).collect();
        groups.join("-")
    }
}

/// What only the owner can read.
#[derive(Serialize, Deserialize)]
struct Owned {
    epoch: u64,
    key: SpaceKey,
    /// Public keys are kept from the moment of sharing, so a key change never asks the server.
    members: Vec<Member>,
}

/// What a member receives, wrapped to their public key.
#[derive(Serialize, Deserialize)]
struct Wrapped {
    space: Id,
    epoch: u64,
    key: SpaceKey,
}

/// One row of `GET /spaces`.
#[derive(Serialize, Deserialize, Clone)]
pub struct StoredSpace {
    pub id: Id,
    pub owner: String,
    pub version: u64,
    pub epoch: u64,
    /// Encrypted under the current key.
    pub name: Vec<u8>,
    /// The current key: [`Owned`] for the owner, [`Wrapped`] for a member.
    pub key: Vec<u8>,
    /// For epochs 2, 3, ...: the previous key, encrypted under that epoch's key.
    pub links: Vec<Vec<u8>>,
}

/// Body of `POST /spaces`. Creates a space or replaces its members, all or nothing.
#[derive(Serialize, Deserialize)]
pub struct SpaceUpdate {
    pub id: Id,
    /// 1 creates the space. Anything else must directly follow the stored version.
    pub version: u64,
    pub epoch: u64,
    pub name: Vec<u8>,
    pub own: Vec<u8>,
    /// Present exactly when this starts a new epoch.
    pub link: Option<Vec<u8>>,
    /// Every member, with their wrapped key.
    pub members: Vec<(String, Vec<u8>)>,
}

/// A space this account can read.
#[derive(Clone)]
pub struct Space {
    pub id: Id,
    pub owner: String,
    pub name: String,
    version: u64,
    /// One key per epoch, oldest first.
    pub keys: Vec<SpaceKey>,
    /// None if someone else owns the space.
    pub members: Option<Vec<Member>>,
}

#[derive(Default)]
pub struct Spaces {
    pub readable: Vec<Space>,
    /// Owners of spaces that can't be opened. Anyone can share rubbish with anyone, and that
    /// must not lock people out of their own files.
    pub unreadable: Vec<String>,
    /// Own spaces that the server had an older state of. This was just repaired.
    pub rolled_back: Vec<String>,
}

/// What to tell the user about [`Spaces::rolled_back`].
pub const ROLLED_BACK: &str = "The server went back to older data, perhaps from a backup. People \
    whose access you had ended are still kept out. Files and shares added since then may be gone.";

/// The latest state of an own space that this device knows of.
#[derive(Serialize, Deserialize, PartialEq)]
struct Seen {
    version: u64,
    members: Vec<Member>,
}

fn aad(what: &str, space: &Id, n: u64) -> Vec<u8> {
    [what.as_bytes(), space, &n.to_be_bytes()].concat()
}

impl Space {
    /// What the user calls it: `name` for an own space, `owner/name` for someone else's.
    pub fn label(&self) -> String {
        match self.members {
            Some(_) => self.name.clone(),
            None => format!("{}/{}", self.owner, self.name),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.keys.len() as u64
    }

    fn open(user: &str, keystore: &Keystore, s: &StoredSpace) -> Result<Self> {
        let (epoch, key, members) = if s.owner == user {
            let sealed_for = aad("space/own/v1", &s.id, s.version);
            let plain = open(&keystore.owner_key(), &sealed_for, &s.key)?;
            let own: Owned = postcard::from_bytes(&plain)?;
            (own.epoch, own.key, Some(own.members))
        } else {
            let plain = age::decrypt(&keystore.identity()?, &s.key)?;
            let wrapped: Wrapped = postcard::from_bytes(&plain)?;
            ensure!(wrapped.space == s.id, "this key is for another space");
            (wrapped.epoch, wrapped.key, None)
        };
        ensure!(
            epoch == s.epoch && epoch == s.links.len() as u64 + 1,
            "the space's keys don't belong together"
        );
        let mut keys = vec![key];
        for (i, link) in s.links.iter().enumerate().rev() {
            let epoch = i as u64 + 2;
            let newer = &keys[keys.len() - 1];
            let plain = open(&newer.chain(), &aad("space/link/v1", &s.id, epoch), link)?;
            keys.push(postcard::from_bytes(&plain)?);
        }
        let name = open(
            &keys[0].meta(),
            &aad("space/name/v1", &s.id, epoch),
            &s.name,
        )?;
        let name: String = postcard::take_from_bytes(&name)?.0;
        // Someone else chose this name, and it gets printed on a terminal.
        ensure!(valid_user(&name), "bad space name");
        keys.reverse();
        Ok(Self {
            id: s.id,
            owner: s.owner.clone(),
            name,
            version: s.version,
            keys,
            members,
        })
    }

    /// `rotated`: the last key is new in this version.
    fn seal(&self, keystore: &Keystore, rotated: bool) -> Result<SpaceUpdate> {
        let epoch = self.epoch();
        let key = self.keys.last().context("a space has a key")?;
        let members = self.members.clone().unwrap_or_default();
        let wrapped = postcard::to_stdvec(&Wrapped {
            space: self.id,
            epoch,
            key: key.clone(),
        })?;
        let wrap = |m: &Member| {
            let recipient = pq::Recipient::from_str(&m.public)
                .map_err(|e| anyhow!("{} has a bad public key: {e}", m.user))?;
            Ok((m.user.clone(), age::encrypt(&recipient, &wrapped)?))
        };
        let wraps: Result<_> = members.iter().map(wrap).collect();
        let link = match (rotated, self.keys.as_slice()) {
            (true, [.., old, new]) => Some(seal(
                &new.chain(),
                &aad("space/link/v1", &self.id, epoch),
                &postcard::to_stdvec(old)?,
            )),
            _ => None,
        };
        let mut name = postcard::to_stdvec(&self.name)?;
        pad(&mut name, MIN_PADDED);
        let own = postcard::to_stdvec(&Owned {
            epoch,
            key: key.clone(),
            members,
        })?;
        Ok(SpaceUpdate {
            id: self.id,
            version: self.version,
            epoch,
            name: seal(&key.meta(), &aad("space/name/v1", &self.id, epoch), &name),
            own: seal(
                &keystore.owner_key(),
                &aad("space/own/v1", &self.id, self.version),
                &own,
            ),
            link,
            members: wraps?,
        })
    }
}

impl Account {
    fn http(&self) -> Result<Http> {
        Http::new(&self.server, Some(self.token))
    }

    fn seen_file(&self) -> Option<PathBuf> {
        Some(self.device.as_ref()?.join("spaces"))
    }

    /// What this device remembers. Nothing if the file is missing, damaged or someone else's.
    fn seen(&self) -> Result<BTreeMap<Id, Seen>> {
        let Some(path) = self.seen_file() else {
            return Ok(BTreeMap::new());
        };
        let sealed = match fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
            sealed => sealed.with_context(|| format!("can't read {path:?}"))?,
        };
        let plain = open(&self.keystore.device_key(), SEEN, &sealed);
        let seen = plain.and_then(|plain| Ok(postcard::from_bytes(&plain)?));
        Ok(seen.unwrap_or_default())
    }

    /// Never replaces what is known by something older.
    fn remember(&self, spaces: &[Space]) -> Result<()> {
        let Some(path) = self.seen_file() else {
            return Ok(());
        };
        let mut seen = self.seen()?;
        let mut changed = false;
        for space in spaces {
            let known = seen.get(&space.id).map_or(0, |s| s.version);
            if let Some(members) = &space.members
                && known < space.version
            {
                let (version, members) = (space.version, members.clone());
                seen.insert(space.id, Seen { version, members });
                changed = true;
            }
        }
        if changed {
            let sealed = seal(
                &self.keystore.device_key(),
                SEEN,
                &postcard::to_stdvec(&seen)?,
            );
            fs::create_dir_all(path.parent().context("no folder")?)
                .map_err(Into::into)
                .and_then(|()| replace_file(&path, &sealed))
                .with_context(|| {
                    format!("can't remember on this device who has access: {path:?}")
                })?;
        }
        Ok(())
    }

    /// Takes access away again from everyone who no longer had it in `seen`.
    fn repair(&self, space: &Space, seen: &Seen) -> Result<Space> {
        let mut members = own_members(space)?;
        members.retain(|m| seen.members.contains(m));
        let mut space = self.update(space, members.clone(), true)?;
        // The other devices must see a version that is newer than the one they know.
        while space.version <= seen.version {
            space = self.update(&space, members.clone(), false)?;
        }
        Ok(space)
    }

    /// Own spaces, and spaces others share with this account.
    pub fn spaces(&self) -> Result<Spaces> {
        // Read first: another program on this device may change a space in the meantime.
        let seen = self.seen()?;
        let body = self.http()?.get("/spaces", u64::MAX)?;
        let mut spaces = Spaces::default();
        for stored in postcard::from_bytes::<Vec<StoredSpace>>(&body)? {
            match Space::open(&self.user, &self.keystore, &stored) {
                Ok(space) => spaces.readable.push(space),
                Err(_) => spaces.unreadable.push(stored.owner),
            }
        }
        for space in &mut spaces.readable {
            let Some((seen, members)) = seen.get(&space.id).zip(space.members.as_ref()) else {
                continue;
            };
            let same = seen.version == space.version && seen.members == *members;
            if seen.version >= space.version && !same {
                *space = self.repair(space, seen)?;
                spaces.rolled_back.push(space.label());
            }
        }
        self.remember(&spaces.readable)?;
        spaces.readable.sort_by_key(Space::label);
        Ok(spaces)
    }

    /// Fails once after the server went back to older data, so that nobody misses it.
    pub fn space(&self, label: &str) -> Result<Space> {
        let spaces = self.spaces()?;
        ensure!(
            spaces.rolled_back.is_empty(),
            "{ROLLED_BACK} Nothing was done; check your files, then try again."
        );
        let found = spaces.readable.into_iter().find(|s| s.label() == label);
        found.with_context(|| format!("no space named {label}"))
    }

    /// Returns false if it already exists.
    pub fn create_space(&self, name: &str) -> Result<bool> {
        ensure!(
            valid_user(name),
            "a space name is 1 to 64 of: a-z 0-9 . _ -"
        );
        let space = Space {
            id: self.keystore.space_id(name),
            owner: self.user.clone(),
            name: name.into(),
            version: 1,
            keys: vec![SpaceKey(random())],
            members: Some(vec![]),
        };
        self.send(&space, false)
    }

    fn send(&self, space: &Space, rotated: bool) -> Result<bool> {
        let update = space.seal(&self.keystore, rotated)?;
        self.http()?.post("/spaces", &postcard::to_stdvec(&update)?)
    }

    /// This account as others see it.
    pub fn me(&self) -> Result<Member> {
        Ok(Member {
            user: self.user.clone(),
            public: self.keystore.public()?,
        })
    }

    /// Someone's public key, according to the server. Compare [`Member::code`] with them.
    pub fn look_up(&self, user: &str) -> Result<Member> {
        ensure!(valid_user(user), "not a user name: {user}");
        Ok(Member {
            user: user.into(),
            public: ask(&self.http()?, "/users/key", &user)?,
        })
    }

    /// Let `member` read and search everything in the space, old and new.
    pub fn share(&self, space: &Space, member: Member) -> Result<()> {
        let mut members = own_members(space)?;
        ensure!(member.user != self.user, "you own this space");
        ensure!(
            members.iter().all(|m| m.user != member.user),
            "already shared with {}",
            member.user
        );
        members.push(member);
        self.update(space, members, false).map(drop)
    }

    /// Stop sharing with `user`. Nothing added from now on is readable with the keys they have.
    pub fn revoke(&self, space: &Space, user: &str) -> Result<()> {
        let mut members = own_members(space)?;
        let before = members.len();
        members.retain(|m| m.user != user);
        ensure!(members.len() < before, "not shared with {user}");
        self.update(space, members, true).map(drop)
    }

    fn update(&self, old: &Space, members: Vec<Member>, rotate: bool) -> Result<Space> {
        let mut new = old.clone();
        new.version += 1;
        new.members = Some(members);
        if rotate {
            new.keys.push(SpaceKey(random()));
        }
        ensure!(
            self.send(&new, rotate)?,
            "the space was changed by another device at the same time; try again"
        );
        self.remember(std::slice::from_ref(&new))?;
        Ok(new)
    }
}

fn own_members(space: &Space) -> Result<Vec<Member>> {
    space
        .members
        .clone()
        .with_context(|| format!("only {} can change who sees this space", space.owner))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(update: SpaceUpdate, links: &[Vec<u8>], key: Vec<u8>) -> StoredSpace {
        StoredSpace {
            id: update.id,
            owner: "alice".into(),
            version: update.version,
            epoch: update.epoch,
            name: update.name,
            key,
            links: links.to_vec(),
        }
    }

    /// Alice's space at epoch 3, shared with Bob, as each of them gets it from the server.
    fn shared() -> (Keystore, Keystore, Space, StoredSpace, StoredSpace) {
        let (alice, bob) = (Keystore::new(), Keystore::new());
        let mut space = Space {
            id: random(),
            owner: "alice".into(),
            name: "friends".into(),
            version: 1,
            keys: vec![SpaceKey(random())],
            members: Some(vec![Member {
                user: "bob".into(),
                public: bob.public().unwrap(),
            }]),
        };
        let mut links = vec![];
        for _ in 0..2 {
            space.version += 1;
            space.keys.push(SpaceKey(random()));
            links.extend(space.seal(&alice, true).unwrap().link);
        }
        let update = || space.seal(&alice, false).unwrap();
        let own = stored(update(), &links, update().own);
        let u = update();
        // `own` is sealed afresh each time, so take one update's name with its own blob.
        let wrapped = u.members[0].1.clone();
        let theirs = stored(u, &links, wrapped);
        (alice, bob, space, own, theirs)
    }

    fn raw(space: &Space) -> Vec<Key> {
        space.keys.iter().map(|k| k.0).collect()
    }

    #[test]
    fn owner_and_member_get_every_key_in_order() {
        let (alice, bob, space, own, theirs) = shared();
        let opened = Space::open("alice", &alice, &own).unwrap();
        assert_eq!(raw(&opened), raw(&space));
        assert_eq!((opened.label(), opened.epoch()), ("friends".into(), 3));
        assert_eq!(opened.members, space.members);
        let opened = Space::open("bob", &bob, &theirs).unwrap();
        assert_eq!(raw(&opened), raw(&space));
        assert_eq!(opened.label(), "alice/friends");
        assert!(opened.members.is_none());
        assert!(Space::open("eve", &Keystore::new(), &theirs).is_err());
    }

    #[test]
    fn mixed_up_or_altered_keys_are_refused() {
        let (alice, bob, _, own, theirs) = shared();
        type Change = fn(&mut StoredSpace);
        let changes: [Change; 7] = [
            |s| s.id[0] ^= 1, // another space's key
            |s| s.epoch = 2,
            |s| s.links.swap(0, 1),
            |s| drop(s.links.pop()),
            |s| s.links.push(s.links[0].clone()),
            |s| s.name[40] ^= 1,
            |s| s.key[40] ^= 1,
        ];
        for (i, change) in changes.iter().enumerate() {
            for (user, keystore, stored) in [("alice", &alice, &own), ("bob", &bob, &theirs)] {
                let mut bad = stored.clone();
                change(&mut bad);
                assert!(Space::open(user, keystore, &bad).is_err(), "{user} {i}");
            }
        }
        let mut old = own;
        old.version -= 1;
        assert!(Space::open("alice", &alice, &old).is_err());
    }

    /// The server knows Alice's public key, so it can wrap a key of its own to her.
    #[test]
    fn an_owner_never_accepts_a_key_wrapped_to_their_public_key() {
        let (alice, _, mut space, _, _) = shared();
        let public = alice.public().unwrap();
        space.members.as_mut().unwrap()[0].public = public;
        let forged = space.seal(&Keystore::new(), false).unwrap();
        let wrapped = forged.members[0].1.clone();
        let mut row = stored(forged, &[], wrapped);
        row.links = {
            let link = |n: usize| {
                let mut s = space.clone();
                s.keys.truncate(n);
                s.seal(&alice, true).unwrap().link.unwrap()
            };
            vec![link(2), link(3)]
        };
        assert!(Space::open("alice", &alice, &row).is_err());
        // As somebody else's space it opens, but then it is marked as theirs and read-only.
        row.owner = "server".into();
        let opened = Space::open("alice", &alice, &row).unwrap();
        assert!(opened.members.is_none() && opened.label() != "friends");
    }

    #[test]
    fn codes_depend_on_the_name_and_the_key() {
        let member = |user: &str, public: &str| Member {
            user: user.into(),
            public: public.into(),
        };
        let code = member("bob", "age1x").code();
        assert_eq!(code.len(), 24);
        assert_ne!(code, member("bob", "age1y").code());
        assert_ne!(code, member("rob", "age1x").code());
    }
}
