export const SWATCH_CLASSES = {
    '#3b82f6': 'iface-swatch-blue',
    '#ef4444': 'iface-swatch-red',
    '#22c55e': 'iface-swatch-green',
    '#f59e0b': 'iface-swatch-amber',
    '#8b5cf6': 'iface-swatch-violet',
    '#ec4899': 'iface-swatch-pink',
    '#06b6d4': 'iface-swatch-cyan',
    '#6366f1': 'iface-swatch-indigo',
};

export const getSwatchClass = (color) => SWATCH_CLASSES[(color || '').toLowerCase()] || 'iface-swatch-blue';
