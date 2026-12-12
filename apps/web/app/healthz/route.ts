export const dynamic = "force-dynamic";

/** Liveness for the web container itself; does not call the API. */
export function GET(): Response {
  return Response.json({ status: "ok" });
}
