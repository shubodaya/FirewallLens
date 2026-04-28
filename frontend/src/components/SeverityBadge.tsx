import type { Severity } from "../api";

const styles: Record<Severity, string> = {
  low: "border-green-200 bg-green-50 text-green-700",
  medium: "border-amber-200 bg-amber-50 text-amber-700",
  high: "border-orange-200 bg-orange-50 text-orange-700",
  critical: "border-red-200 bg-red-50 text-red-700"
};

export default function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex rounded-md border px-2 py-1 text-xs font-semibold capitalize ${styles[severity]}`}>
      {severity}
    </span>
  );
}
