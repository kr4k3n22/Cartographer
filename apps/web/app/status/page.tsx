import { parseReadiness, type Readiness } from "@/lib/readiness";

// Render on every request so the status reflects the services right now.
export const dynamic = "force-dynamic";

const apiOrigin = process.env.CARTOGRAPHER_API_INTERNAL_URL ?? "http://cartographer-api:8000";

async function loadReadiness(): Promise<Readiness | null> {
  try {
    const response = await fetch(`${apiOrigin}/api/v1/ready`, {
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
    return parseReadiness(await response.json());
  } catch {
    return null;
  }
}

export default async function StatusPage() {
  const readiness = await loadReadiness();
  return (
    <main>
      <h1>Cartographer</h1>
      <p>
        Foundations build (M0). Mapping, imports and analysis are not implemented yet; this page
        only reports whether the core services are reachable.
      </p>
      <h2>Service status</h2>
      {readiness === null ? (
        <p role="status">The API is not answering. Check that the cartographer-api container is running.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">Service</th>
              <th scope="col">State</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>API</td>
              <td>ok</td>
            </tr>
            {Object.entries(readiness.checks).map(([name, state]) => (
              <tr key={name}>
                <td>{name}</td>
                <td>{state === "ok" ? "ok" : "unavailable"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </main>
  );
}
