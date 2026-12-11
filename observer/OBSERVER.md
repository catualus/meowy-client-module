# The Meowy Network observer

If you run a Garry's Mod server and found a player that turned out to be us, this page is for you.

## What it is

Some servers show more players in the server list than are really playing: bots made to look like
people, or accounts that join and idle around the clock. The Meowy Client Pack's server list marks
those servers, so players can see the real count before they join. Most of that comes from public
data (the server list itself, and what each server answers to standard queries). When those numbers
look suspicious, the observer, a normal Garry's Mod client on our own machine, joins the server
for about ten minutes and counts how many players show any sign of a person.

It's the same idea as a mystery shopper: it doesn't announce itself in game, because a server
that fakes its players could otherwise act differently while it's there. It isn't secret, though.
This page says who it is, so anyone who wants to can check.

## How to recognise it

| | |
|---|---|
| Address it connects from | `138.201.62.52` |
| Steam account(s) | [76561198843746147](https://steamcommunity.com/profiles/76561198843746147). Server owners: allowlist this SteamID64 to let the observer check your server (see meowynetwork.com/observer) |

## When it visits

- Only servers the public checks flagged or showed a warning sign on (a block of players
  connected for six hours or more or online around the clock, or a count pinned at full for
  hours), or that we queued by hand to check a report.
- At most once every three hours per server, for about ten minutes, plus its download time.
- A server that refuses it (a kick, a VPN or region block, a lobby-only server) isn't visited
  again for a day. A refusal about our address counts for every server on that machine, and
  so do refusals from two of its servers.

## What it does on your server

- It joins as a player and stands still at the spawn. It doesn't chat, move, buy or use anything.
- By default a visit runs no code in your server's Lua at all. It runs the game's `status`
  command, which gives the scoreboard: pings and connection times. It also reads, from the
  observer's own module and only what the game already received:
  - the player positions the engine holds for players in its view;
  - the footsteps and other sounds the server sent it (the server sends footsteps to every
    player who can hear them);
  - the scoreboard data every client gets: score, deaths, team and health.
- Only on a visit we queue by hand does it also run a small Lua script in its own game that
  counts, every five seconds:
  - players who moved or turned (it can only see those near it, as with any player);
  - players whose ping, score, DarkRP job or money changed, or who chatted or spoke.

  This is everything any client receives. If your server stops that script, or kicks the
  observer for it, later visits to your server go back to `status` only.

### What a server's anticheat will and won't see

Be aware of how the observer is built, because some anticheats would call it suspicious:

- **It runs its script through the game's Lua library directly** (`lua_shared`), not through
  `RunString`. An anticheat that watches `RunString` or `CompileString` to block client Lua
  won't see the script, so the observer can't be stopped that way. Kicking or banning its
  SteamID or address does stop it.
- **Its module is in the game's folders only while the game starts.** The loader goes into
  `lua/bin` and a line into `menu.lua` just before launch, and both are removed once the module
  has loaded, so a server's Lua that lists those folders finds nothing.
- It never changes what it sends to the server, never reads memory the game didn't receive,
  and never touches another player.

We built it this way so a server faking its player count can't hide from it. It also means a
server owner, an anticheat vendor or Valve could reasonably treat the observer as an unknown
client tool: its Steam account could be kicked, banned or flagged, which would stop the checks.
Who it is stays public (the table above), so a server that doesn't want it can block it, or opt
out below.
- It downloads your content like any player, with low texture quality, and skips models,
  materials and sounds unless your map needs them.

## What it keeps

Counts only. For each visit:
- how many players were there, how many it could see, and how many stood still;
- how many showed any activity: seen moving, heard walking, or whose score, deaths, team or
  health changed;
- how many kept a flat ping under 15 ms the whole visit;
- the largest group that joined within the same two minutes, and how long after the earliest
  join that group arrived;
- how many connections had a SteamID no real client can have: the same ID twice, `STEAM_ID_LAN`,
  or `STEAM_ID_PENDING` for most of the visit;
- the server's own public player count before, during and after the visit.

- how many of the public Steam profiles connected for 10 minutes or more Steam showed playing
  Garry's Mod on this server, and how many it showed playing something else.

To check that last point, the SteamIDs of players connected for 10 minutes or more go to Meowy
Network's backend once per visit. The backend asks Steam's public profile API where each
account is playing and keeps only the two counts. The IDs aren't stored or logged anywhere.
No names, chat or positions leave the observer's machine. While a visit runs, the console log,
which holds the `status` tables, stays on that machine, and it is cleared before the next visit.

A visit labels the server in one of four ways:
- **Verified** only on positive evidence. The visit must check most of the listed players and
  see at least half of them doing something. The label lasts 48 hours.
- **Checked**, with no badge, when the visit found nothing wrong but couldn't confirm the count.
- **Suspicious**, with the reasons and no player count, when there is one kind of evidence of a
  fake count, or only what public data shows.
- **Fake** only when a visit finds two different kinds of evidence. One kind alone can have an
  innocent cause, like a restart, slow Steam sign-ins, or a shared account. The kinds are:
  - **Count:** the server lists more players than are connected, or its public count drops
    while the observer is in and comes back after it leaves.
  - **SteamIDs:** duplicate or invalid SteamIDs that no real client has.
  - **Steam presence:** a block of connected accounts that Steam shows playing something else.
  - **Behaviour:** a block of at least 6 players, and at least 30% of those it could judge, idle
    on a flat ping that never moved. Or most players in view standing still for ten minutes,
    together with a large group that joined long after the server's other players.
  - **Public data:** what the regular crawl of the server list and queries found.

  Standing still alone never counts.

Every label change is kept with the counts it rested on. A server's owner can appeal a label on
[meowynetwork.com/observer](https://meowynetwork.com/observer), with the same proof as opting out
(below). The label then shows that an appeal is open, the observer visits again, and a person
reads the appeal next to the evidence. If the label is overturned, everything measured before
then is cleared. Meowy Network's own servers are judged the same way as everyone else's.

What the observer measures is in this repository's `observer/`; the thresholds are in Meowy
Network's website backend.

## Opting out

On [meowynetwork.com/observer](https://meowynetwork.com/observer): enter your server's address, put
the code it gives you in your server's name for a moment, and press check. Only whoever runs a
server can change its name, so that's the proof it's yours. We keep only the address and the
date. From then on the observer never visits or queues it, even by hand, and you can opt back in
the same way. One address at a time: many servers share a machine. Your server can still be
marked from public data and from reports by players who use the Client Pack.

## Source

Everything the observer runs is in this repository's `observer/` folder: the game module
(`src/`), the Lua it runs (`lua/`), the supervisor that takes visits from our backend
(`supervisor/`), and the machine it runs on (`vm/`).
