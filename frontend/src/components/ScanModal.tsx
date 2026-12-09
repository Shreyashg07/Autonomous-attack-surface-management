import { useEffect, useState } from "react";
import { Crosshair, Radar } from "lucide-react";
import { api } from "../lib/api";
import type { Domain } from "../lib/types";
import { Badge, Button, Modal } from "./UI";
import { useToast } from "./Toast";

const modules = [
  ["subdomain_enum", "Subdomain enum"],
  ["dns_resolver", "DNS resolver"],
  ["port_scanner", "Port scanner"],
  ["http_probe", "HTTP probe"],
  ["tech_fingerprint", "Tech fingerprint"],
  ["ssl_analyzer", "TLS analyzer"],
  ["cve_correlator", "CVE correlator"],
] as const;

export function ScanModal({
  open,
  onClose,
  domains,
  initialDomainId,
  onLaunched,
}: {
  open: boolean;
  onClose: () => void;
  domains: Domain[];
  initialDomainId?: string;
  onLaunched?: () => void;
}) {
  const { pushToast } = useToast();
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("Manual console scan");
  const [selectedModules, setSelectedModules] = useState<string[]>(modules.map(([id]) => id));
  const [labMode, setLabMode] = useState(false);
  const [simulate, setSimulate] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const initial = domains.find((item) => item.id === initialDomainId) ?? domains[0];
    setTarget(initial?.name ?? "");
    setError(null);
  }, [open, initialDomainId, domains]);

  const toggleModule = (moduleId: string) => {
    setSelectedModules((current) =>
      current.includes(moduleId) ? current.filter((item) => item !== moduleId) : [...current, moduleId],
    );
  };

  const launch = async () => {
    const name = target.trim().toLowerCase().replace(/\.$/, "");
    if (!name) {
      setError("Enter a domain to scan.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      let domain = domains.find((item) => item.name === name);
      if (!domain) {
        domain = await api.createDomain({
          name,
          display_name: name,
          criticality: "high",
          authorization_reference: `DEMO-AUTH-${Date.now().toString(36).toUpperCase()}`,
          tags: ["demo"],
        });
      }
      await api.launchScan(domain.id, {
        modules: selectedModules,
        reason,
        lab_mode: labMode,
        simulate,
      });
      pushToast(
        simulate ? "Demo scan queued" : "Scan queued",
        simulate
          ? `${name} is being populated with test subdomains and findings at every severity.`
          : "The worker will pick it up on the next cycle.",
        "success",
      );
      onLaunched?.();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to queue scan");
    } finally {
      setSubmitting(false);
    }
  };

  const name = target.trim().toLowerCase().replace(/\.$/, "");
  const domain = domains.find((item) => item.name === name);
  const isNew = Boolean(name) && !domain;

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Launch discovery scan"
      subtitle="Queue an authorized discovery cycle against a monitored domain."
      width={580}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" icon={Crosshair} loading={submitting} onClick={launch}>
            Queue scan
          </Button>
        </>
      }
    >
      <div className="scan-modal">
        <label className="field">
          <span>Target domain</span>
          <input
            list="scan-domain-options"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            placeholder="example.com"
            autoComplete="off"
          />
          <datalist id="scan-domain-options">
            {domains.map((item) => (
              <option key={item.id} value={item.name}>
                {item.criticality}
              </option>
            ))}
          </datalist>
          <small className="field-hint">
            Type any domain. New domains are created automatically and queued for an authorized scan.
          </small>
        </label>

        {domain && (
          <div className="scan-target">
            <span className="scan-target-icon">
              <Radar size={18} />
            </span>
            <div>
              <strong>{domain.display_name}</strong>
              <span>
                {domain.asset_count ?? 0} assets · authorization {domain.authorization_reference ?? "DEMO-AUTO"}
              </span>
            </div>
            <Badge tone="success" dot>
              authorized
            </Badge>
          </div>
        )}

        {isNew && (
          <div className="scan-target">
            <span className="scan-target-icon">
              <Radar size={18} />
            </span>
            <div>
              <strong>{name}</strong>
              <span>new domain · authorization will be recorded automatically</span>
            </div>
            <Badge tone="warning" dot>
              new
            </Badge>
          </div>
        )}

        <div className="field">
          <span>Modules</span>
          <div className="module-grid">
            {modules.map(([id, label]) => (
              <button
                type="button"
                key={id}
                className={`module-chip ${selectedModules.includes(id) ? "is-selected" : ""}`}
                onClick={() => toggleModule(id)}
              >
                <span className="module-check">{selectedModules.includes(id) ? "✓" : ""}</span>
                {label}
              </button>
            ))}
          </div>
        </div>

        <label className="field">
          <span>Reason / change reference</span>
          <input
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder="e.g. CHG-2041 quarterly exposure review"
          />
        </label>

        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={simulate}
            onChange={(event) => setSimulate(event.target.checked)}
          />
          <span>
            Simulated demo findings
            <small>
              Discovers 5–6 test subdomains and injects critical, high, medium and low findings so
              dashboards, alerts and History populate instantly.
            </small>
          </span>
        </label>

        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={labMode}
            onChange={(event) => setLabMode(event.target.checked)}
          />
          <span>
            Lab mode
            <small>Allow loopback and private lab targets. Only use with explicit authorization.</small>
          </span>
        </label>

        {error && <div className="inline-error">{error}</div>}
      </div>
    </Modal>
  );
}
