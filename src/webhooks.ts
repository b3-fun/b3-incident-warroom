/**
 * Posts a JSON message to an incoming webhook the operator configured (Slack or Discord). These URLs belong to
 * the operator's own workspace, not to B3IQ, so this is the one place the app calls `fetch` itself.
 */
export function postWebhook(url: string, message: Record<string, string>): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(message),
  });
}
