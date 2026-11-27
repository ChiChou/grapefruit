export interface ClassTree {
  names: string[];
  parents: number[];
}

export function tree(names: string[], parent: (name: string) => string | null): ClassTree {
  const ids = new Map<string, number>();
  for (let index = 0; index < names.length; index++) ids.set(names[index], index);
  const parents: number[] = [];
  for (let index = 0; index < names.length; index++) {
    const name = parent(names[index]);
    if (name === null) {
      parents.push(-1);
      continue;
    }
    let id = ids.get(name);
    if (id === undefined) {
      id = names.length;
      ids.set(name, id);
      names.push(name);
    }
    parents.push(id);
  }
  return { names, parents };
}
