# Inventory prototype (0.4)

Standalone UX prototype; open index.html in a browser. Uses synthetic fixtures
only and never contacts the app, modifies real records or persists changes.
Separate local filters for assets and stock, all organizations initially.
Create, edit, move within an organization, archive/restore and inspect history.
Independent user, accountable employee, department, location and lifecycle axes.
A written-off machine can still be working and in reserve. The companion lifecycle.html prototype demonstrates direct movement, removal with disposition and assembly decisions using synthetic data. Stock lots, cross-organization transfers and live links are separate slices.

Run browser checks from the repository root with installed web dependencies:
    node tests/inventory-prototype-smoke.mjs
    MIRV_PROTOTYPE_FIREFOX=1 node tests/inventory-prototype-smoke.mjs

See ADR 0020 for persistence, access and lifecycle contracts required before
connecting the UI to the production API.

Run the lifecycle prototype smoke in both browsers: node tests/inventory-lifecycle-prototype.mjs.
