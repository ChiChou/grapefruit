const epoch = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
let sequence = 0;
export function callId() { return `${epoch}-${++sequence}`; }
