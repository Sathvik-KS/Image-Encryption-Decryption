import React from 'react';
import type { HistogramChannels } from '../services/opencv';
import './HistogramChart.css';

interface HistogramChartProps {
  title: string;
  subtitle: string;
  data: HistogramChannels;
}

const CHANNEL_COLORS: Record<string, string> = {
  red: '#ef4444',
  green: '#22c55e',
  blue: '#38bdf8',
  gray: '#e2e8f0',
};

const HistogramChart: React.FC<HistogramChartProps> = ({ title, subtitle, data }) => {
  const keys = Object.keys(data).filter((k) => k !== 'alpha' && Array.isArray(data[k as keyof HistogramChannels]));
  const allValues = keys.flatMap((k) => data[k as keyof HistogramChannels] || []);
  const maxVal = Math.max(1, ...allValues);

  const width = 420;
  const height = 140;

  const buildPolyline = (bins: number[]) => {
    const step = width / Math.max(1, bins.length - 1);
    return bins
      .map((v, idx) => {
        const x = (idx * step).toFixed(1);
        const y = (height - (v / maxVal) * (height - 12) - 4).toFixed(1);
        return `${x},${y}`;
      })
      .join(' ');
  };

  return (
    <div className="histogram-card">
      <div className="histogram-header">
        <strong>{title}</strong>
        <span className="histogram-subtitle">{subtitle}</span>
      </div>
      <svg viewBox={`0 0 ${width} ${height}`} className="histogram-svg">
        {keys.map((key) => {
          const bins = data[key as keyof HistogramChannels];
          if (!bins) return null;
          return (
            <polyline
              key={key}
              fill="none"
              stroke={CHANNEL_COLORS[key] || '#cbd5e1'}
              strokeWidth="1.8"
              strokeOpacity="0.88"
              points={buildPolyline(bins)}
            />
          );
        })}
      </svg>
      <div className="histogram-legend">
        {keys.map((k) => (
          <span key={k} className={`legend-${k}`}>
            ● {k}
          </span>
        ))}
      </div>
    </div>
  );
};

export default HistogramChart;
