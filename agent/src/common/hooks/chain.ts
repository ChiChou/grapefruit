export function chain<A extends unknown[], R>(base: (...args: A) => R) {
  type Call = (...args: A) => R;
  const layers: { wrap: (next: Call) => Call }[] = [];
  return {
    call: (...args: A) => layers.reduceRight((next, layer) => layer.wrap(next), base)(...args),
    add(wrap: (next: Call) => Call) {
      const layer = { wrap };
      layers.push(layer);
      return () => { const index = layers.indexOf(layer); if (index >= 0) layers.splice(index, 1); return layers.length; };
    },
  };
}
