# Design system
Calm professional dense interface, no decorative oversized cards. Desktop collapsible sidebar 220px; responsive mobile navigation. Shared organization selector defaults to All organizations; creating an organization resets it to All. The organization directory is never scoped by that selector; only its own search and active/archive filters apply. Global search (Ctrl+K), Esc closes. One heading and at most one breadcrumb. Table rows 36px, compact 28–32px optional; text 14px; spacing 4/8/12/16/24. Context editing, saved filters, configurable columns and bulk actions. RU/EN, keyboard focus, WCAG AA target, states not color only, reduced motion.

Light: background #f5f6f8, surface #fff, text #182230, border #dce2eb, accent #365fc4.
Dark: background #10151d, surface #1a222e, text #e5e9f0, border #344052, accent #7c9df5.
Local Inter/JetBrains Mono planned; system fallbacks in prototype. No CDN.

Brand: interlocking archive/module tiles, no weapons imagery. Wordmark M.I.R.V., Built to remember. SVG mark and favicon, check small sizes and monochrome; PNG variants later.
Footer: version, short linked commit, UTC build date, GitHub. Prototype clearly labeled, no fabricated release info.

Sections: overview, assets, stock, Runbooks, Vault, integrations, settings; Agent section: agents, registration keys, installation, schedules, addressed requests and offline import (implemented in `web/`; Inventory matching/discovered devices/stock suggestions remain #222 design screens in `prototype/agent/`). Agent screens follow the UX gate with local per-module organization filters defaulting to all accessible organizations, no global organization selector, one heading and at most one breadcrumb/back control, and verified desktop/mobile, light/dark, keyboard/a11y, empty/loading/error and RU/EN states (`prototype/agent/`, `web/agents-smoke.mjs`). Asset tabs: overview, configuration, software, accounting, docs, links, history. Documents: collections, search, editor/source/preview, versions. Vault: in-app metadata list, create/edit dialogs and explicit reveal/copy actions; no separate provider UI required. Show only authorized records and independently check each reveal. Values never enter search, Markdown, exports or MCP. Identity: registered OIDC clients and independent app authorization. See ADR 0018.

Archived organizations have Restore and Delete permanently actions. Permanent deletion requires choosing record disposition and explicitly confirming the selected organization. Never preselect a destructive mode; show affected record counts once modules exist.
