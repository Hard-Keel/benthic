// Compare two encryption inventories (CycloneDX 1.6 CBOMs): what was added, what went away, and what
// changed, like a key size, a parameter set, a risk or the places it is used. Works on CBOMs from this
// tool and from other tools that write CycloneDX cryptographic assets.
//
//   quantum-scan diff before.cbom.json after.cbom.json [--format text|json] [--fail-on added,new-risk]
// Risks that mean something to fix: a new one, or more places using it, is a step back.
const RISKY = new Set(["weak-now", "quantum-vulnerable", "secret", "exposed", "check"]);
function flatten(v, prefix, out) {
    if (v === null || v === undefined)
        return;
    if (Array.isArray(v)) {
        const simple = v.every((x) => typeof x !== "object" || x === null);
        if (simple)
            out[prefix] = v.map(String).sort().join(", ");
        else
            v.forEach((x, i) => flatten(x, `${prefix}[${i}]`, out));
        return;
    }
    if (typeof v === "object") {
        for (const [k, x] of Object.entries(v))
            flatten(x, prefix ? `${prefix}.${k}` : k, out);
        return;
    }
    out[prefix] = String(v);
}
/** The assets in a CBOM. Throws a plain-English error when the file isn't one. */
export function readCbom(text, label) {
    let doc;
    try {
        doc = JSON.parse(text);
    }
    catch {
        throw new Error(`${label} isn't JSON. Use a CycloneDX CBOM, like the one --cbom writes.`);
    }
    if (doc.bomFormat !== "CycloneDX" || !Array.isArray(doc.components))
        throw new Error(`${label} isn't a CycloneDX document with components.`);
    const out = new Map();
    const walk = (list) => {
        for (const c of list) {
            if (Array.isArray(c.components))
                walk(c.components);
            const crypto = c.type === "cryptographic-asset" || c.cryptoProperties;
            const lib = c.type === "library" || c.type === "framework";
            if (!c.name || (!crypto && !lib))
                continue;
            const assetType = crypto ? (c.cryptoProperties?.assetType ?? "unknown") : "library";
            const key = lib ? `library:${(c.purl ?? c.name).replace(/@[^@/]*$/, "").toLowerCase()}` : `${assetType}:${c.name.toLowerCase()}`;
            const properties = {};
            if (c.cryptoProperties) {
                const { assetType: _a, ...rest } = c.cryptoProperties;
                flatten(rest, "", properties);
            }
            const risk = c.properties?.find((p) => p.name === "hardkeel:risk")?.value;
            const places = (c.evidence?.occurrences ?? []).filter((o) => o.location).map((o) => `${o.location}${o.line ? `:${o.line}` : ""}`);
            const prev = out.get(key);
            if (prev) {
                prev.places.push(...places);
                continue;
            }
            out.set(key, { key, name: c.name, assetType, ...(risk ? { risk } : {}), ...(c.version ? { version: c.version } : {}), properties, places });
        }
    };
    walk(doc.components);
    return [...out.values()];
}
const fileOf = (place) => place.replace(/:\d+$/, "");
export function diffCbom(before, after) {
    const a = new Map(before.map((x) => [x.key, x]));
    const b = new Map(after.map((x) => [x.key, x]));
    const added = after.filter((x) => !a.has(x.key));
    const removed = before.filter((x) => !b.has(x.key));
    const changed = [];
    let unchanged = 0;
    for (const [k, x] of b) {
        const y = a.get(k);
        if (!y)
            continue;
        const changes = [];
        if ((y.risk ?? "") !== (x.risk ?? ""))
            changes.push({ field: "risk", ...(y.risk ? { before: y.risk } : {}), ...(x.risk ? { after: x.risk } : {}) });
        if ((y.version ?? "") !== (x.version ?? ""))
            changes.push({ field: "version", ...(y.version ? { before: y.version } : {}), ...(x.version ? { after: x.version } : {}) });
        for (const f of new Set([...Object.keys(y.properties), ...Object.keys(x.properties)])) {
            if (y.properties[f] !== x.properties[f])
                changes.push({ field: f, ...(y.properties[f] !== undefined ? { before: y.properties[f] } : {}), ...(x.properties[f] !== undefined ? { after: x.properties[f] } : {}) });
        }
        // Places: by file, since lines move when anything above them changes.
        const fy = new Set(y.places.map(fileOf));
        const fx = new Set(x.places.map(fileOf));
        const newFiles = [...fx].filter((f) => !fy.has(f)).sort();
        const goneFiles = [...fy].filter((f) => !fx.has(f)).sort();
        if (changes.length || newFiles.length || goneFiles.length || x.places.length !== y.places.length)
            changed.push({ name: x.name, assetType: x.assetType, changes, placesBefore: y.places.length, placesAfter: x.places.length, newFiles, goneFiles });
        else
            unchanged++;
    }
    const byName = (p, q) => p.name.localeCompare(q.name);
    return { added: added.sort(byName), removed: removed.sort(byName), changed: changed.sort(byName), unchanged };
}
/** Steps back: an asset added with a risk to fix, or one that became risky or is used in more places. */
export function newRisk(d, after) {
    const risk = new Map(after.map((x) => [`${x.assetType}:${x.name}`, x.risk]));
    const out = [];
    for (const x of d.added)
        if (x.risk && RISKY.has(x.risk))
            out.push(x.name);
    for (const c of d.changed) {
        const r = risk.get(`${c.assetType}:${c.name}`);
        const became = c.changes.find((x) => x.field === "risk" && x.after && RISKY.has(x.after));
        if (became || (r && RISKY.has(r) && c.placesAfter > c.placesBefore))
            out.push(c.name);
    }
    return out;
}
export function cbomDiffText(d) {
    if (!d.added.length && !d.removed.length && !d.changed.length)
        return `No change: the same ${d.unchanged} encryption asset${d.unchanged === 1 ? "" : "s"} in both.`;
    const out = [`${d.added.length} added, ${d.removed.length} removed, ${d.changed.length} changed, ${d.unchanged} the same.`];
    const label = (x) => `${x.name} (${x.assetType}${x.risk ? `, ${x.risk}` : ""})`;
    const where = (places) => (places.length ? `  ${places.slice(0, 3).join(", ")}${places.length > 3 ? `, and ${places.length - 3} more` : ""}` : "");
    if (d.added.length) {
        out.push("", "Added");
        for (const x of d.added)
            out.push(`  ${label(x)}${where(x.places)}`);
    }
    if (d.removed.length) {
        out.push("", "Removed");
        for (const x of d.removed)
            out.push(`  ${label(x)}`);
    }
    if (d.changed.length) {
        out.push("", "Changed");
        for (const c of d.changed) {
            const bits = [];
            if (c.placesAfter !== c.placesBefore)
                bits.push(`${c.placesBefore} -> ${c.placesAfter} places`);
            for (const x of c.changes)
                bits.push(`${x.field} ${x.before ?? "(none)"} -> ${x.after ?? "(none)"}`);
            if (c.newFiles.length)
                bits.push(`now also in ${c.newFiles.slice(0, 3).join(", ")}${c.newFiles.length > 3 ? ` and ${c.newFiles.length - 3} more` : ""}`);
            if (c.goneFiles.length)
                bits.push(`no longer in ${c.goneFiles.slice(0, 3).join(", ")}${c.goneFiles.length > 3 ? ` and ${c.goneFiles.length - 3} more` : ""}`);
            out.push(`  ${c.name} (${c.assetType}): ${bits.join("; ")}`);
        }
    }
    return out.join("\n");
}
