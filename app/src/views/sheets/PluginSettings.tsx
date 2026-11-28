import { useEffect, useRef, useState, type ReactNode } from "react";
import { NumberField, Row, Switch, TextField } from "../../components/Controls";
import { Icon } from "../../design/icons";
import { inTauri } from "../../lib/api";
import { t } from "../../lib/i18n";

type Package = { version: string; checksum: string; upstream: string };
type Drive = { enabled: boolean; threads: number };
type Catalog = {
  runtime_ready: boolean; running: boolean; requested: boolean;
  drives: Record<string, Drive>;
  staged: Package | null; previous: Package | null; candidate: Package | null;
  candidate_error: boolean; update_available: boolean;
};
type Release = { status: "not_published" | "published"; tag?: string };
type Hint = "not_found" | "not_checked" | "disabled_hint" | "present_unknown" | "enabled_hint";
type Migration = { supported: boolean; desktop_detected: boolean; browsers: { id: string; hint: Hint }[] };

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) throw new Error("Desktop only");
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}
function Group({ title, children }: { title: string; children: ReactNode }) {
  return <div className="group"><div className="group__t">{title}</div><div className="card">{children}</div></div>;
}
const names = [
  ["baidu", "Baidu Netdisk"], ["ali", "Aliyun Drive"], ["quark", "Quark Drive"],
  ["123", "123 Cloud Drive"], ["mobile", "China Mobile Cloud Drive"], ["tianyi", "Tianyi Cloud Drive"],
  ["xunlei", "Xunlei Drive"], ["uc", "UC Drive"],
] as const;

function driveName(id: string): string {
  switch (id) {
    case "baidu": return t("Baidu Netdisk");
    case "ali": return t("Aliyun Drive");
    case "quark": return t("Quark Drive");
    case "123": return t("123 Cloud Drive");
    case "mobile": return t("China Mobile Cloud Drive");
    case "tianyi": return t("Tianyi Cloud Drive");
    case "xunlei": return t("Xunlei Drive");
    case "uc": return t("UC Drive");
    default: return id;
  }
}
export function PluginSettings() {
  const [state, setState] = useState<Catalog | null>(null);
  const [release, setRelease] = useState<Release | null>(null);
  const [digest, setDigest] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const pending = useRef(false);
  const alive = useRef(true);
  async function run(work: () => Promise<void>) {
    if (pending.current) return;
    pending.current = true; setBusy(true); setFailed(false);
    try { await work(); }
    catch { if (alive.current) setFailed(true); }
    finally { pending.current = false; if (alive.current) setBusy(false); }
  }
  const refresh = async () => { const s = await call<Catalog>("plugin_catalog_status"); if (alive.current) setState(s); };
  const change = (args: Record<string, unknown>) => void run(async () => {
    const s = await call<Catalog>("plugin_catalog_preferences", args);
    if (alive.current) setState(s);
  });
  useEffect(() => {
    alive.current = true;
    if (inTauri) void run(refresh);
    return () => { alive.current = false; };
  }, []);
  const canStage = !!state?.update_available && /^[0-9a-fA-F]{64}$/.test(digest.trim()) &&
    state.candidate?.checksum.toLowerCase() === digest.trim().toLowerCase();

  return <>
    <p className="lead">{t("Manage the aggregate cloud plugin without changing the download engine.")}</p>
    <div className="banner banner--warn">
      <Icon name="warning" size={18} />
      <div><b>{t("Development candidate — not running")}</b>
        <div className="t-small">{t("Production loading is locked until isolation and download integration are accepted. Preferences below are saved but not applied to downloads.")}</div>
      </div>
    </div>
    {!inTauri && <p className="hint">{t("Plugin management is available only in the desktop app.")}</p>}
    {failed && <p role="alert" className="hint">{t("Plugin operation failed. Check the local candidate files and try again.")}</p>}
    <Group title={t("Aggregate cloud plugin")}>
      <Row title={t("Runtime status")} hint={t("Production sidecar is not enabled in this build.")}>
        <span className="badge badge--warning">{t("Not running")}</span>
      </Row>
      <Row title={t("Requested enablement")} hint={t("Save your preference for a later approved runtime.")}>
        <Switch checked={state?.requested ?? false} disabled={!state || busy} label={t("Requested enablement")}
          onChange={(requested) => change({ requested })} />
      </Row>
      <Row title={t("Staged version")} hint={state?.staged?.upstream}>
        <span>{state?.staged?.version ?? t("No staged candidate")}</span>
      </Row>
      <Row title={t("Previous staged version")}><span>{state?.previous?.version ?? "—"}</span></Row>
      <Row title={t("Latest published release")} hint={t("Remote metadata only; no automatic download or execution.")}>
        <span>{release?.status === "published" ? release.tag : release?.status === "not_published" ? t("No published release") : "—"}</span>
      </Row>
      <div className="srow srow--actions">
        <button type="button" className="btn" disabled={busy || !inTauri} onClick={() => void run(async () => {
          const r = await call<Release>("plugin_catalog_check_release"); if (alive.current) setRelease(r);
        })}>{t("Check remote release")}</button>
        <button type="button" className="btn" disabled={busy || !inTauri} onClick={() => void run(refresh)}>{t("Check local candidate")}</button>
      </div>
    </Group>
    <Group title={t("Verify and stage an update")}>
      <Row title={t("Candidate folder")} hint={t("Place manifest.json and cloud-payload.zip in this folder.")}>
        <button type="button" className="btn btn--sm" disabled={busy || !inTauri}
          onClick={() => void run(() => call<void>("plugin_catalog_open_inbox"))}>{t("Open candidate folder")}</button>
      </Row>
      <Row title={t("Candidate version")} hint={state?.candidate_error ? t("Candidate is incomplete or invalid") : state?.candidate?.upstream}>
        <span>{state?.candidate?.version ?? "—"}</span>
      </Row>
      <Row title={t("Candidate SHA-256")} align="start">
        <span className="t-mono t-small" style={{ overflowWrap: "anywhere", maxWidth: 260 }}>{state?.candidate?.checksum ?? "—"}</span>
      </Row>
      <Row title={t("Independently trusted SHA-256")} hint={t("Use a checksum obtained through a separately trusted source. A hash is not a publisher signature.")}>
        <TextField value={digest} onChange={setDigest} label={t("Independently trusted SHA-256")} mono />
      </Row>
      <div className="srow srow--actions">
        <button type="button" className="btn btn--primary" disabled={busy || !canStage}
          onClick={() => void run(async () => {
            const s = await call<Catalog>("plugin_catalog_stage", { expected: digest });
            if (alive.current) { setState(s); setDigest(""); }
          })}>{t("Stage verified candidate")}</button>
        <button type="button" className="btn" disabled={busy || !state?.previous}
          onClick={() => void run(async () => {
            const s = await call<Catalog>("plugin_catalog_rollback"); if (alive.current) setState(s);
          })}>{t("Roll back staged candidate")}</button>
      </div>
      <Row title={t("Staging is not installation")} hint={t("The package is kept as verified bytes. No ZIP extraction, code execution or queue restart takes place.")} />
    </Group>
    <Group title={t("Cloud drive preferences")}>
      {names.map(([id]) => {
        const d = state?.drives[id];
        return <Row key={id} title={driveName(id)} hint={t("Requested connection count — pending runtime integration")}>
          <div className="inline">
            {d && <NumberField value={d.threads} min={1} max={32} width={80} label={t("Requested connection count")}
              onCommit={(threads) => change({ drive: id, threads })} />}
            <Switch checked={d?.enabled ?? false} disabled={!d || busy} label={driveName(id)}
              onChange={(enabled) => change({ drive: id, enabled })} />
          </div>
        </Row>;
      })}
    </Group>
  </>;
}

function hintText(h: Hint): string {
  switch (h) {
    case "enabled_hint": return t("Likely enabled — possible capture conflict");
    case "present_unknown": return t("Detected — enabled state unknown");
    case "disabled_hint": return t("Cached state suggests disabled");
    case "not_checked": return t("Could not check");
    case "not_found": return t("No IDM hint found");
  }
}
const browserNames: Record<string, string> = { chrome: "Chrome", edge: "Microsoft Edge", firefox: "Firefox" };
const browserPages: Record<string, string> = { chrome: "chrome://extensions/", edge: "edge://extensions/", firefox: "about:addons" };

export function IdmMigration() {
  const [state, setState] = useState<Migration | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const alive = useRef(true);
  const pending = useRef(false);
  const scan = async () => {
    if (pending.current) return;
    pending.current = true; setBusy(true); setFailed(false);
    try {
      const s = await call<Migration>("plugin_idm_scan");
      if (alive.current) setState(s);
    } catch { if (alive.current) setFailed(true); }
    finally { pending.current = false; if (alive.current) setBusy(false); }
  };
  useEffect(() => { alive.current = true; if (inTauri) void scan(); return () => { alive.current = false; }; }, []);
  const conflict = state?.desktop_detected || state?.browsers.some(b => b.hint === "enabled_hint" || b.hint === "present_unknown");
  return <Group title={t("IDM migration")}>
    {conflict && <div className="banner banner--warn">
      <Icon name="warning" size={18} />
      <div><b>{t("Possible IDM capture conflict")}</b><div className="t-small">{t("Turn off IDM browser integration before testing Prism capture.")}</div></div>
    </div>}
    <Row title={t("IDM desktop program")} hint={t("Read-only local detection; no browser or registry changes.")}>
      <span>{state?.supported ? state.desktop_detected ? t("Detected") : t("No IDM hint found") : t("Could not check")}</span>
    </Row>
    {(["chrome", "edge", "firefox"] as const).map(id => {
      const h = state?.browsers.find(b => b.id === id)?.hint ?? "not_checked";
      return <Row key={id} title={browserNames[id]} hint={`${hintText(h)} · ${browserPages[id]}`}>
        <button type="button" className="btn btn--sm" disabled={!inTauri || busy}
          onClick={() => { setFailed(false); void call<void>("plugin_idm_open", { browser: id }).catch(() => setFailed(true)); }}>
          {t("Open extensions")}
        </button>
      </Row>;
    })}
    <Row title={t("Check again")} hint={t("Browser state is based on saved profile data, not a live extension handshake.")}>
      <button type="button" className="btn btn--sm" disabled={!inTauri || busy} onClick={() => void scan()}>{t("Check again")}</button>
    </Row>
    {failed && <p role="alert" className="hint">{t("Could not scan or open the browser. Use the extension page address shown above.")}</p>}
    <Row title={t("Migration steps")} hint={t("In IDM, disable advanced browser integration or uninstall IDM if no longer needed. In each browser, disable IDM Integration Module, enable Prism, restart if necessary, and test capture. No IDM data or settings are changed automatically.")} />
    <Row title={t("Capture verification")} hint={t("No detection result proves that Prism captured a download. Test a normal link, the Alt bypass, and video capture after migration.")} />
  </Group>;
}
