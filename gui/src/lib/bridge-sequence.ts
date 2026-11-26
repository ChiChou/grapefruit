export interface Message {
  id: number;
  timestamp: Date;
  channel: string;
  method: string;
  direction: string;
  event: { callId?: string; phase?: string; capturedAt?: number; expectsReply?: boolean; result?: unknown; outcome?: string };
}
export function time(message: Message) { return Number.isFinite(message.event.capturedAt) ? message.event.capturedAt! : message.timestamp.getTime(); }
export function pairs(messages: Message[]) {
  const groups = new Map<string, Message[]>(), result = new Map<number, { peer: number; elapsed: number }>();
  for (const message of messages) if (message.event.callId) { const key = JSON.stringify([message.channel, message.method, message.event.callId]); const group = groups.get(key) ?? []; group.push(message); groups.set(key, group); }
  for (const group of groups.values()) {
    if (group.length !== 2) continue;
    const request = group.find((message) => message.event.phase === "request"), reply = group.find((message) => message.event.phase === "result");
    if (!request || !reply || request.direction === reply.direction || request.event.expectsReply === false) continue;
    const elapsed = time(reply)-time(request);
    if (!Number.isFinite(elapsed) || elapsed < 0) continue;
    result.set(request.id, { peer: reply.id, elapsed }); result.set(reply.id, { peer: request.id, elapsed });
  }
  return result;
}
