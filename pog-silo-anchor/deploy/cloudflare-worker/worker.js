import registry from "../signed-network-registry.json" with { type: "json" };
import fleetGrid from "../fleet-grid.json" with { type: "json" };

const REGISTRY_BODY = JSON.stringify(registry, null, 2) + "\n";
const FLEET_GRID_BODY = JSON.stringify(fleetGrid, null, 2) + "\n";
const INDEXNOW_KEY = "dbc8454333a245c095d949e534c66c98";
const UI_REDIRECT_URL =
  "https://proofofgeography.com/?registry=https://pog.easyenclave.com/.well-known/pog-registry";

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "access-control-allow-origin": "*",
  "cache-control": "public, max-age=60",
};

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === "GET" || request.method === "HEAD") {
      if (url.pathname === "/" || url.pathname === "/index.html") {
        console.log(
          JSON.stringify({
            event: "redirect_ui",
            path: url.pathname,
            target: UI_REDIRECT_URL,
          })
        );
        return new Response(null, {
          status: 302,
          headers: {
            location: UI_REDIRECT_URL,
            "cache-control": "public, max-age=300",
          },
        });
      }

      if (
        url.pathname === "/.well-known/pog-registry" ||
        url.pathname === "/data/anchors.json"
      ) {
        console.log(
          JSON.stringify({
            event: "serve_registry",
            path: url.pathname,
            anchors: registry.grid.anchors.length,
          })
        );
        return new Response(
          request.method === "HEAD" ? null : REGISTRY_BODY,
          { status: 200, headers: JSON_HEADERS }
        );
      }

      if (url.pathname === "/fleet-grid.json") {
        console.log(
          JSON.stringify({
            event: "serve_fleet_grid",
            path: url.pathname,
            anchors: fleetGrid.anchors.length,
          })
        );
        return new Response(
          request.method === "HEAD" ? null : FLEET_GRID_BODY,
          { status: 200, headers: JSON_HEADERS }
        );
      }
    }

    if (url.pathname === `/${INDEXNOW_KEY}.txt`) {
      const originResp = await fetch(request);
      if (originResp.ok) return originResp;
      return new Response(INDEXNOW_KEY, {
        status: 200,
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "public, max-age=300",
        },
      });
    }

    return fetch(request);
  },
};
