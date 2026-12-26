# MIRV Agent prototype (stage 1)

Standalone synthetic UX prototype for the independent MIRV Agent design
(ADR 0021, `docs/agent.md`, TMS #216). Open `index.html` in a browser. It
never contacts the application, changes real records or persists state.

Screens: agents, registration keys, installation, agent card, schedules,
request queue, discovered devices/discrepancies/stock suggestions and offline
JSON import. The stage 9 production admin UI in `web/` implements agents,
registration keys, installation, scheduled/addressed request management,
offline import, changed-state history and independent raw snapshot
viewing/download with no retention setting, and (TMS #222) discovered devices/
matching, primary host/component Inventory intake, composition reconciliation proposals, discrepancies, organization
policy and stock suggestions. Local
organization filters default to all accessible
organizations in every module; there is no global organization selector.
The header data-state selector demonstrates loaded, loading, empty and error
states for every screen. RU/EN, light/dark, keyboard focus, native dialogs,
single heading and at most one back control are covered.

Run browser checks from the repository root:

    node tests/agent-prototype-smoke.mjs
    node tests/mirv-agent-schema-smoke.mjs

See ADR 0021 and `docs/agent.md` for contracts required before connecting the
prototype to the production API.
