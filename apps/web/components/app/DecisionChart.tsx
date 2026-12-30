'use client';

import React, { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

export interface DecisionChartRow {
  key: string;
  name: string;
  value: number;
  fill: string;
}

export default function DecisionChart({ data }: { data: DecisionChartRow[] }) {
  // Animate bars once on initial mount, never re-animate on 15s polling refetches.
  const [animateInitial, setAnimateInitial] = useState(true);

  useEffect(() => {
    const id = window.setTimeout(() => setAnimateInitial(false), 700);
    return () => window.clearTimeout(id);
  }, []);

  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart
        data={data}
        layout="vertical"
        margin={{ top: 4, right: 20, left: 8, bottom: 0 }}
      >
        <CartesianGrid stroke="#1C2835" strokeDasharray="3 3" horizontal={false} />
        <XAxis
          type="number"
          stroke="#8FA3B5"
          tick={{ fontSize: 11 }}
          allowDecimals={false}
        />
        <YAxis
          type="category"
          dataKey="name"
          width={118}
          stroke="#8FA3B5"
          tick={{ fontSize: 11 }}
        />
        <Tooltip
          cursor={{ fill: 'rgba(19, 28, 38, 0.7)' }}
          contentStyle={{
            backgroundColor: '#0D141C',
            borderColor: '#56708A',
            borderRadius: '6px',
            fontSize: '12px',
            color: '#EAF2F8',
          }}
        />
        <Bar
          dataKey="value"
          radius={[0, 4, 4, 0]}
          minPointSize={3}
          isAnimationActive={animateInitial}
          animationDuration={420}
        >
          {data.map((entry) => (
            <Cell key={entry.key} fill={entry.fill} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
