import { Cell, Pie, PieChart } from "recharts";

export interface DonutSegment {
  key: string;
  value: number;
  color: string;
}

/** Ring with a centre total. With no data it draws an empty track, never fake segments. */
export function Donut({
  segments,
  size = 136,
  label,
}: {
  segments: DonutSegment[];
  size?: number;
  label: string;
}) {
  const total = segments.reduce((n, s) => n + s.value, 0);
  const thickness = Math.round(size * 0.1);
  const data = total > 0 ? segments.filter((s) => s.value > 0) : [{ key: "empty", value: 1, color: "#22272B" }];

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <PieChart width={size} height={size}>
        <Pie
          data={data}
          dataKey="value"
          nameKey="key"
          innerRadius={size / 2 - thickness}
          outerRadius={size / 2}
          startAngle={90}
          endAngle={-270}
          paddingAngle={data.length > 1 ? 2 : 0}
          stroke="none"
          isAnimationActive={false}
        >
          {data.map((d) => (
            <Cell key={d.key} fill={d.color} />
          ))}
        </Pie>
      </PieChart>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-display text-text-primary">{total}</span>
        <span className="text-caption text-text-muted">{label}</span>
      </div>
    </div>
  );
}
