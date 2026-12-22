import type { SensorRow } from "@/lib/facts";

const known = (n: number | null, unit: string) => (n === null ? "Not stated" : `${Number(n.toFixed(3))} ${unit}`);

export function SensorTable({ rows, label }: { rows: SensorRow[]; label: string }) {
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={label}>
      <table className="w-full min-w-[40rem] text-left text-sm">
        <thead className="text-faint">
          <tr>
            {["Sensor", "Type", "Vendor", "Fastest rate", "Power"].map((h) => (
              <th key={h} scope="col" className="px-4 py-2 font-medium sm:px-5">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((s, i) => (
            <tr key={`${s.name}-${i}`} className="border-t border-line">
              <th scope="row" className="px-4 py-2 font-normal sm:px-5">{s.name}</th>
              <td className="px-4 py-2 text-soft sm:px-5">{s.type.replaceAll("_", " ")}</td>
              <td className="px-4 py-2 text-soft sm:px-5">{s.vendor}</td>
              <td className="px-4 py-2 tabular-nums sm:px-5">{s.max_rate_hz === null ? "On change" : `${s.max_rate_hz} Hz`}</td>
              <td className="px-4 py-2 tabular-nums sm:px-5">{known(s.power_ma, "mA")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
