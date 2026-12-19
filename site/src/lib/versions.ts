export interface DocsVersion {
  version: string;
  label: string;
  // Absolute URL path of that version's site root, e.g. "/repo/" or "/repo/v2/".
  href: string;
  // The version this build renders.
  isCurrent: boolean;
}

// The version shown in the docs header badge is sourced at build time from
// NEXT_PUBLIC_DOCS_VERSION, which the deploy-docs workflow derives from the
// git tag (`git describe --tags`) — the SAME source of truth the binary uses
// (Makefile: `VERSION ?= $(shell git describe --tags ...)`). A release tag is
// therefore the single place the version is set, so the docs badge can't drift
// to a stale value nobody remembered to bump. Falls back to "dev" for local
// builds (`npm run dev`, or `npm run build` with no env set).
const docsVersion = process.env.NEXT_PUBLIC_DOCS_VERSION?.trim() || "dev";

// When the deploy workflow publishes several versions of the docs on one site
// (V1 at the root, V2 under /v2/), it passes all of them to every build in
// NEXT_PUBLIC_DOCS_VERSIONS: a JSON array of {version, label, href, current},
// exactly one of them current. Anything else falls back to this build alone.
function publishedVersions(): DocsVersion[] | null {
  const raw = process.env.NEXT_PUBLIC_DOCS_VERSIONS?.trim();
  if (!raw) return null;
  try {
    const list: unknown = JSON.parse(raw);
    if (!Array.isArray(list) || list.length === 0) return null;
    const out: DocsVersion[] = [];
    for (const item of list) {
      const { version, label, href, current } = (item ?? {}) as Record<string, unknown>;
      if (typeof version !== "string" || typeof label !== "string" || typeof href !== "string") return null;
      if (!href.startsWith("/")) return null;
      out.push({ version, label, href, isCurrent: current === true });
    }
    return out.filter((v) => v.isCurrent).length === 1 ? out : null;
  } catch {
    return null;
  }
}

export const versions: DocsVersion[] = publishedVersions() ?? [
  {
    version: docsVersion,
    label: `v${docsVersion} (latest)`,
    href: "/",
    isCurrent: true,
  },
];

export const currentVersion = versions.find((v) => v.isCurrent)!;
export const hasMultipleVersions = versions.length > 1;
