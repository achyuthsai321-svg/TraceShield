import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from "@tanstack/react-query";
import {
  ShieldCheck,
  PanelsTopLeft,
  Activity,
  Bell,
  FolderSearch,
  ScanLine,
  Grid3X3,
  PlayCircle,
  Files,
  Settings,
  LogOut,
  ChevronRight,
  ArrowLeft,
  Users,
  TriangleAlert,
  Radio,
  Download,
  Search,
  Network,
  Clock,
  FileCheck2,
  NotebookPen,
  Sparkles,
} from "lucide-react";
import { ReactFlow, Background, Controls } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import * as echarts from "echarts";
import "./style.css";
type Row = Record<string, any>;
const client = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});
let env = "demo",
  csrf = "";
const base = "/api/v1/";
async function api(path: string, method = "GET", body?: unknown) {
  const file = body instanceof FormData;
  const res = await fetch(base + path, {
    method,
    headers: {
      "x-environment": env,
      "x-traceshield": "1",
      "x-csrf": csrf,
      ...(file ? {} : { "content-type": "application/json" }),
    },
    body: file ? body : JSON.stringify(body),
  });
  if (res.status === 401 && path !== "auth/login" && path !== "auth/me")
    location.reload();
  if (!res.ok)
    throw Error(
      (await res.json().catch(() => ({}))).detail ||
        "Request failed " + res.status,
    );
  if (res.headers.has("Content-Disposition")) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await res.blob());
    a.download = res.headers.get("Content-Disposition")!.split('"')[1];
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    return;
  }
  return res.json();
}
function useData(path: string, initial: any = [], interval = 0): any {
  const q = useQuery({
    queryKey: [env, path],
    queryFn: () => api(path),
    enabled: !!path,
    refetchInterval: interval || false,
  });
  useEffect(() => {
    if (q.error) notify(q.error.message);
  }, [q.error]);
  return q.data ?? initial;
}
let notify = (s: string) => {};
async function run(
  path: string,
  body?: unknown,
  method = "POST",
  cb?: (x: any) => void,
) {
  try {
    const out = await api(path, method, body);
    if (path !== "auth/logout") client.invalidateQueries();
    if (cb) cb(out);
    else notify("Saved successfully");
  } catch (e) {
    notify(String(e));
  }
}
const date = (s: string) => s.slice(11, 19),
  pretty = (x: any) => JSON.stringify(x, null, 2);
const names = [
  "Overview",
  "Event explorer",
  "Alerts",
  "Incidents",
  "Detection rules",
  "ATT&CK coverage",
  "Replay lab",
  "Reports",
  "Administration",
];
const icons = [
  PanelsTopLeft,
  Activity,
  Bell,
  FolderSearch,
  ScanLine,
  Grid3X3,
  PlayCircle,
  Files,
  Settings,
];
function Brand() {
  return (
    <strong className="brand">
      <ShieldCheck size={30} />
      Trace<span>Shield</span>
    </strong>
  );
}
function Badge({ v }: { v: string }) {
  return <span className={"badge " + v}>{v}</span>;
}
function Table({
  titles,
  children,
}: {
  titles: string[];
  children: React.ReactNode;
}) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {titles.map((t) => (
              <th key={t}>{t}</th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
      {!React.Children.count(children) && <p>No records in this view.</p>}
    </div>
  );
}
function Chart({ items, pie = false }: { items: Row[]; pie?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const chart = echarts.init(ref.current!);
    const bins: Record<string, number> = {};
    items.forEach((e) => {
      const d = new Date(Math.floor(Date.parse(e.timestamp) / 600000) * 600000)
        .toISOString()
        .slice(5, 16)
        .replace("T", " ");
      bins[d] = (bins[d] || 0) + 1;
    });
    const keys = Object.keys(bins).sort();
    chart.setOption(
      pie
        ? {
            color: ["#ef4444", "#f97316", "#eab308", "#22c55e"],
            legend: {
              orient: "vertical",
              right: "4%",
              top: "middle",
              textStyle: { color: "#bccce1" },
              itemGap: 15,
            },
            series: [
              {
                type: "pie",
                radius: ["58%", "78%"],
                center: ["30%", "50%"],
                label: { show: false },
                data: ["Critical", "High", "Medium", "Low"].map((name) => {
                  const value = items.filter((x) => x.severity === name).length;
                  return { name: name + "    " + value, value };
                }),
              },
            ],
            title: {
              text: String(items.length),
              left: "29%",
              top: "42%",
              textAlign: "center",
              textStyle: { color: "#fff", fontSize: 23 },
            },
          }
        : {
            grid: { left: 32, right: 26, top: 20, bottom: 32 },
            tooltip: { trigger: "axis" },
            xAxis: {
              type: "category",
              data: keys,
              axisLabel: {
                color: "#94a3b8",
                formatter: (v: string) => v.slice(-5),
              },
            },
            yAxis: {
              type: "value",
              minInterval: 1,
              axisLabel: { color: "#94a3b8" },
              splitLine: { lineStyle: { color: "#29374c" } },
            },
            series: [
              {
                type: "line",
                smooth: 0.25,
                data: keys.map((k) => bins[k]),
                lineStyle: { width: 3, color: "#38bdf8" },
                itemStyle: { color: "#38bdf8" },
                areaStyle: {
                  color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                    { offset: 0, color: "#0284c799" },
                    { offset: 1, color: "#0284c700" },
                  ]),
                },
              },
            ],
          },
    );
    const obs = new ResizeObserver(() => chart.resize());
    obs.observe(ref.current!);
    return () => {
      obs.disconnect();
      chart.dispose();
    };
  }, [items, pie]);
  return <div ref={ref} style={{ height: 200 }} />;
}
function Security({ user }: { user: Row }) {
  const [secret, setSecret] = useState(""),
    [codes, save] = useState<string[]>([]),
    [msg, setMsg] = useState("");
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>Account security</button>
      {open && (
        <dialog open className="security">
          <h2>Account security</h2>
          {codes.length ? (
            <>
              <h3>Save your single-use recovery codes</h3>
              <p>
                Keep these offline. They will disappear when you close this
                dialog. Wait for a new authenticator code before signing back
                in.
              </p>
              <pre>{codes.join("\n")}</pre>
            </>
          ) : user.mfa ? (
            <p>Authenticator verification is enabled.</p>
          ) : (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                const f = e.currentTarget;
                try {
                  const data = Object.fromEntries(new FormData(f));
                  const result = await api(
                    "auth/mfa/" + (secret ? "confirm" : "start"),
                    "POST",
                    data,
                  );
                  setMsg("");
                  if (secret) {
                    save(result.codes);
                    setSecret("");
                    f.reset();
                    client.invalidateQueries({ queryKey: ["me"] });
                  } else setSecret(result.secret);
                } catch (error) {
                  setMsg(String(error));
                }
              }}
            >
              <p>
                Enable two-step sign-in with a time-based authenticator app.
              </p>
              <label>
                Current password
                <input
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                />
              </label>
              {secret && (
                <>
                  <p>
                    Add this key to your authenticator within 10 minutes. Keep
                    it private.
                  </p>
                  <code>{secret}</code>
                  <label>
                    Six-digit code
                    <input name="otp" pattern="[0-9]{6}" required />
                  </label>
                </>
              )}
              <button className="primary">
                {secret ? "Verify and enable" : "Set up authenticator"}
              </button>
            </form>
          )}
          <p role="alert">{msg}</p>
          <button
            onClick={() => {
              setOpen(false);
              setSecret("");
              setMsg("");
              save([]);
            }}
          >
            Close
          </button>
        </dialog>
      )}
    </>
  );
}

function Recovery() {
  const [lost, change] = useState(false),
    [msg, set] = useState("");
  return (
    <details>
      <summary>Recover my account</summary>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const f = e.currentTarget;
          try {
            await api("auth/recover", "POST", {
              ...Object.fromEntries(new FormData(f)),
              lost_device: lost,
            });
            f.reset();
            change(false);
            set(
              "Password reset. Sign in again. If you reset your device, enroll a new authenticator.",
            );
          } catch (error) {
            set(String(error));
          }
        }}
      >
        <p>
          Use a saved recovery code from authenticator enrollment. Password
          recovery keeps two-step sign-in enabled.
        </p>
        <input name="name" placeholder="Username" required />
        <input
          name="code"
          type="password"
          placeholder="Single-use recovery code"
          required
        />
        <label>
          <input
            type="checkbox"
            checked={lost}
            onChange={(e) => change(e.target.checked)}
          />{" "}
          I lost my authenticator
        </label>
        {lost && (
          <input
            name="current_password"
            type="password"
            placeholder="Current password"
            required
          />
        )}
        <input
          type="password"
          autoComplete="new-password"
          name="password"
          minLength={14}
          placeholder="New password (14+ characters)"
          required
        />
        <button>Reset password</button>
        <p role="status">{msg}</p>
      </form>
    </details>
  );
}

function Login() {
  const [error, set] = useState("");
  return (
    <main className="login">
      <section>
        <Brand />
        <h1>Analyst sign-in</h1>
        <p>Identity & email investigations</p>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api(
                "auth/login",
                "POST",
                Object.fromEntries(new FormData(e.currentTarget)),
              );
              client.invalidateQueries();
            } catch (e) {
              set(e instanceof Error ? e.message : "Unable to sign in");
            }
          }}
        >
          <label>
            Username
            <input name="name" required autoComplete="username" />
          </label>
          <label>
            Password
            <input
              name="password"
              type="password"
              required
              autoComplete="current-password"
            />
          </label>
          <label>
            Authenticator code (if enabled)
            <input
              name="otp"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
            />
          </label>
          <button className="primary">
            Sign in <ChevronRight />
          </button>
          {error && (
            <p role="alert" className="failure">
              {error}
            </p>
          )}
          <details>
            <summary>Local demo sign-in help</summary>
            <p>
              Use <strong>l1</strong> (lowercase L and digit 1). Open .env in
              your installation folder and copy only the value after
              TS_L1_PASSWORD=. Editing this file cannot reset an existing
              account.
            </p>
          </details>
        </form>
        <Recovery />
      </section>
    </main>
  );
}
function App() {
  const [toast, set] = useState("");
  notify = set;
  useEffect(() => {
    if (toast) {
      const t = setTimeout(() => set(""), 5000);
      return () => clearTimeout(t);
    }
  }, [toast]);
  const me = useQuery({ queryKey: ["me"], queryFn: () => api("auth/me") });
  if (me.isPending) return <p>Connecting…</p>;
  if (!me.data) return <Login />;
  csrf = me.data.csrf;
  return (
    <>
      <Workspace user={me.data} />
      {toast && (
        <div role="status" className="toast" onClick={() => set("")}>
          {toast}
        </div>
      )}
    </>
  );
}
function Workspace({ user }: { user: Row }) {
  const [severity, setSeverity] = useState("All"),
    [state, setState] = useState("All"),
    [query, setQuery] = useState("");
  const [page, go] = useState(0),
    [id, select] = useState(""),
    [scope, update] = useState(env);
  useEffect(() => {
    const socket = new WebSocket(
      (location.protocol === "https:" ? "wss://" : "ws://") +
        location.host +
        "/api/v1/updates/" +
        scope,
    );
    socket.onmessage = (e) => {
      if (JSON.parse(e.data).changed)
        client.invalidateQueries({ queryKey: [scope] });
    };
    return () => socket.close();
  }, [scope]);
  const admin = user.role === "admin";
  const incidents: Row[] = useData("incidents", [], 15000),
    alerts: Row[] = useData("alerts", [], 15000),
    events: Row[] = useData(admin ? "" : "events", [], 15000),
    stats = useData("events/statistics", {}, 15000);
  const visibleAlerts = alerts.filter(
    (a) =>
      (severity === "All" || severity === a.severity) &&
      (state === "All" || state === a.status) &&
      [a.id, a.title, a.user, a.owner, a.incident]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const open = (id: string) => {
    select(id);
    go(3);
  };
  function navigate(i: number) {
    select("");
    go(i);
  }
  const count = Object.values(stats.sources || {}).reduce<number>(
    (s, x: any) => s + x.count,
    0,
  );
  const metrics = [
    ["Security events", count, Activity],
    [
      "Active alerts",
      alerts.filter((x) => x.status !== "Resolved").length,
      Bell,
    ],
    [
      "Critical incidents",
      incidents.filter((x) => x.level === "Critical" && x.status !== "Closed")
        .length,
      TriangleAlert,
    ],
    [
      "Open cases",
      incidents.filter((x) => x.status !== "Closed").length,
      FolderSearch,
    ],
    ["Identities", new Set(incidents.map((x) => x.user)).size, Users],
  ] as const;
  const list = (
    <section>
      <header>
        <h2>Investigation queue</h2>
        <small>Highest risk first</small>
      </header>
      <Table titles={["Incident", "Identity", "Risk", "Status", "Analyst", ""]}>
        {incidents.map((x) => (
          <tr key={x.id}>
            <td>
              <b>{x.title}</b>
              <small>{x.id}</small>
            </td>
            <td>{x.user}</td>
            <td>
              <Badge v={x.level} /> {x.score}
            </td>
            <td>{x.status}</td>
            <td>{x.owner || "Unassigned"}</td>
            <td>
              {!admin && (
                <button onClick={() => open(x.id)}>
                  Inspect <ChevronRight />
                </button>
              )}
            </td>
          </tr>
        ))}
      </Table>
    </section>
  );
  return (
    <div className="shell">
      <aside>
        <Brand />
        <small>OPERATIONS</small>
        {names.map((n, i) => {
          const Icon = icons[i];
          return (i === 8 ? !admin : admin && [1, 6].includes(i)) ? null : (
            <React.Fragment key={n}>
              {(i === 4 || i === 6) && (
                <small>{i === 4 ? "ENGINEERING" : "WORKSPACE"}</small>
              )}
              <button
                className={page === i ? "selected" : ""}
                onClick={() => navigate(i)}
              >
                <Icon />
                {n}
              </button>
            </React.Fragment>
          );
        })}
        <div className="account">
          <Security user={user} />
          <b>
            {user.name} · {user.role.toUpperCase()}
          </b>
          <button
            onClick={() =>
              run("auth/logout", undefined, "POST", () => location.reload())
            }
          >
            <LogOut /> Sign out
          </button>
        </div>
      </aside>
      <main>
        <header className="top">
          <div>
            <small>TRACE SHIELD &nbsp; / &nbsp; SOC WORKSPACE</small>
            <h1>{id ? "Investigation console" : names[page]}</h1>
          </div>
          <div className="row">
            <span className="cyan">
              <Radio /> Local lab
            </span>
            <select
              aria-label="Environment"
              value={scope}
              onChange={(e) => {
                env = e.target.value;
                update(env);
                navigate(0);
              }}
            >
              <option value="demo">Demo data</option>
              <option value="imports">Imports</option>
            </select>
          </div>
        </header>
        <div key={scope + page + id} className="stack">
          {page === 0 && (
            <>
              <div className="metrics">
                {metrics.map(([n, v, I]) => (
                  <section key={n}>
                    <header>
                      {n}
                      <I />
                    </header>
                    <strong>{v}</strong>
                  </section>
                ))}
              </div>
              <div className="split">
                <section>
                  <header>
                    <h2>{admin ? "Alert" : "Event"} volume</h2>
                    <small>10 min buckets · UTC</small>
                  </header>
                  <Chart items={admin ? alerts : events} />
                </section>
                <section>
                  <h2>Alert severity</h2>
                  <Chart items={alerts} pie />
                </section>
              </div>
              {list}
              <section>
                <h2>Source activity</h2>
                <div className="row">
                  {Object.entries(stats.sources || {}).map(([n, s]: any) => (
                    <article key={n}>
                      {n.toUpperCase()} · {s.count}
                      <small>Received {s.last.slice(0, 19)} UTC</small>
                    </article>
                  ))}
                </div>
                <p>
                  {stats.rejected?.length || 0} rejected rows ·{" "}
                  {stats.jobs?.filter((j: Row) => j.state === "pending")
                    .length || 0}{" "}
                  search jobs pending
                </p>
              </section>
            </>
          )}
          {page === 1 && (
            <Explorer events={events} stats={stats} role={user.role} />
          )}
          {page === 2 && (
            <section>
              <header>
                <h2>Alert triage</h2>
                <small aria-live="polite">
                  {visibleAlerts.length} of {alerts.length} alerts
                </small>
              </header>
              <div className="row triage">
                <input
                  aria-label="Search alerts"
                  placeholder="Rule, user, analyst or case"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
                <select
                  aria-label="Filter severity"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                >
                  {["All", "Critical", "High", "Medium", "Low"].map((v) => (
                    <option key={v} value={v}>
                      {v === "All" ? "All severities" : v}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter status"
                  value={state}
                  onChange={(e) => setState(e.target.value)}
                >
                  {["All", "New", "Acknowledged", "Resolved"].map((v) => (
                    <option key={v} value={v}>
                      {v === "All" ? "All statuses" : v}
                    </option>
                  ))}
                </select>
                <button
                  onClick={() => {
                    setQuery("");
                    setSeverity("All");
                    setState("All");
                  }}
                >
                  Clear filters
                </button>
              </div>
              {!visibleAlerts.length && <p>No alerts match this view.</p>}
              <Table
                titles={[
                  "Severity",
                  "Detection",
                  "User",
                  "UTC",
                  "Status",
                  "Owner",
                  "",
                ]}
              >
                {visibleAlerts.map((a) => (
                  <tr key={a.key}>
                    <td>
                      <Badge v={a.severity} />
                    </td>
                    <td>
                      {a.title}
                      <small>{a.id}</small>
                    </td>
                    <td>{a.user}</td>
                    <td>{date(a.timestamp)}</td>
                    <td>
                      {admin ? (
                        a.status
                      ) : (
                        <select
                          value={a.status}
                          onChange={(e) =>
                            run(
                              "alerts/" +
                                a.key +
                                "/status?state=" +
                                e.target.value,
                              undefined,
                              "PATCH",
                            )
                          }
                        >
                          {["New", "Acknowledged", "Resolved"].map((x) => (
                            <option key={x}>{x}</option>
                          ))}
                        </select>
                      )}
                    </td>
                    <td>
                      {a.owner ||
                        (!admin && (
                          <button
                            onClick={() => run("alerts/" + a.key + "/assign")}
                          >
                            Take
                          </button>
                        ))}
                    </td>
                    <td>
                      {!admin && (
                        <button onClick={() => open(a.incident)}>
                          Case <ChevronRight />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </Table>
            </section>
          )}
          {page === 3 &&
            (id ? (
              <Investigation id={id} user={user} back={() => select("")} />
            ) : (
              list
            ))}
          {(page === 4 || page === 5) && (
            <Rules role={user.role} coverage={page === 5} />
          )}
          {page === 6 && <Lab />}
          {page === 7 && <Reports cases={incidents} />}
          {page === 8 && <Admin user={user} />}
        </div>
      </main>
    </div>
  );
}
function Explorer({
  events,
  stats,
  role,
}: {
  events: Row[];
  stats: Row;
  role: string;
}) {
  const [q, set] = useState(""),
    [src, filter] = useState(""),
    [day, when] = useState("");
  return (
    <section>
      <header>
        <h2>Normalized events · UTC</h2>
        {env === "imports" ? (
          <input
            aria-label="Import"
            type="file"
            accept=".json,.csv,.jsonl"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) {
                const data = new FormData();
                data.set("file", f);
                run("events/import", data, "POST", (x) =>
                  notify(
                    x.accepted +
                      " accepted · " +
                      x.duplicates +
                      " duplicates · " +
                      x.rejected +
                      " rejected",
                  ),
                );
                e.target.value = "";
              }
            }}
          />
        ) : (
          <small>Switch to Imports to upload files</small>
        )}
      </header>
      <div className="row">
        <Search />
        <input
          placeholder="User, IP or event ID"
          value={q}
          onChange={(e) => set(e.target.value)}
        />
        <select onChange={(e) => filter(e.target.value)}>
          <option value="">All sources</option>
          {Object.keys(stats.sources || {}).map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
        <input type="date" onChange={(e) => when(e.target.value)} />
      </div>
      {stats.rejected?.length > 0 && (
        <details>
          <summary>Rejected rows</summary>
          <pre>{pretty(stats.rejected)}</pre>
        </details>
      )}
      {events
        .filter(
          (e) =>
            (!src || src === e.source) &&
            e.timestamp.startsWith(day) &&
            pretty(e).toLowerCase().includes(q.toLowerCase()),
        )
        .slice(0, 500)
        .map((e) => (
          <details key={e.event_id}>
            <summary>
              {e.timestamp.slice(0, 19)} · {e.source} · {e.user} · {e.action} ·{" "}
              {e.status}
            </summary>
            <pre>{pretty(e)}</pre>
            {role !== "l1" && (
              <button
                onClick={() => run("raw/" + e.raw_event_id, undefined, "GET")}
              >
                Download entire source batch
              </button>
            )}
          </details>
        ))}
      <p>Showing up to 500 matches.</p>
    </section>
  );
}
function Investigation({
  id,
  user,
  back,
}: {
  id: string;
  user: Row;
  back: () => void;
}) {
  const path = "incidents/" + id;
  const files: Row[] = useData(path + "/attachments");
  const leads: Row[] = useData(path + "/related");
  const d = useData(path, null),
    events: Row[] = useData(path + "/timeline"),
    proof: Row[] = useData(path + "/evidence"),
    requests: Row[] = useData("responses");
  const [tab, set] = useState(0),
    [text, edit] = useState(""),
    [summary, show] = useState<Row>(),
    [filter, search] = useState("");
  if (!d) return <p>Opening case…</p>;
  const closed = d.status === "Closed";
  const nodes = [
    d.user,
    ...new Set(
      events.flatMap((e) => [e.source_ip, e.device_id, e.session_id, e.source]),
    ).values(),
  ]
    .filter(Boolean)
    .map((label, i) => ({
      id: String(i),
      data: { label },
      position: i ? { x: 310, y: (i - 1) * 68 } : { x: 0, y: 155 },
      style: {
        background: i ? "#172944" : "#154585",
        color: "white",
        border: "1px solid #348de0",
        width: 215,
      },
    }));
  return (
    <>
      <header>
        <button onClick={back}>
          <ArrowLeft /> All cases
        </button>
        <small>
          {id} / {d.status}
        </small>
      </header>
      <section>
        <header>
          <div>
            <Badge v={d.level} /> <b>{d.score} / 100</b>
            <h1>{d.title}</h1>
            <p>
              {d.user} · {d.owner || "Unassigned"} · {d.alerts.length} alerts
            </p>
          </div>
          {!closed && (
            <div className="row">
              <button onClick={() => run(path, undefined, "PATCH")}>
                Assign to me
              </button>
              <button
                className="primary"
                onClick={() => run(path + "/escalate")}
              >
                Escalate
              </button>
            </div>
          )}
        </header>
        <div className="row">
          {Object.entries(d.parts).map(([k, v]: any) => (
            <article key={k}>
              {k} <b>+{v}</b>
            </article>
          ))}
        </div>
        <p>
          Alerts grouped by account within 60 minutes. Shared IP addresses alone
          never link cases.
        </p>
      </section>
      <div className="split">
        <section>
          <div className="row">
            {["Timeline", "Relationships", "Evidence", "Detections"].map(
              (n, i) => {
                const I = [Clock, Network, FileCheck2, ScanLine][i];
                return (
                  <button
                    key={n}
                    className={tab === i ? "selected" : ""}
                    onClick={() => set(i)}
                  >
                    <I />
                    {n}
                  </button>
                );
              },
            )}
          </div>
          {tab === 0 && (
            <>
              <input
                placeholder="Filter evidence"
                onChange={(e) => search(e.target.value)}
              />
              {events
                .filter((e) => pretty(e).includes(filter))
                .map((e) => (
                  <details key={e.event_id}>
                    <summary>
                      <span className="cyan">{date(e.timestamp)} UTC</span>{" "}
                      &nbsp; {e.action} · {e.status}
                      <small>
                        {e.event_id} / {e.source} / {e.source_ip}
                      </small>
                    </summary>
                    <pre>{pretty(e)}</pre>
                  </details>
                ))}
            </>
          )}
          {tab === 1 && (
            <section>
              <h3>Related investigations</h3>
              {!leads.length && (
                <p>
                  No shared identity, session, device or message within an hour.
                </p>
              )}
              {leads.map((l) => (
                <article key={l.id}>
                  {l.id} · {l.user}
                  <small>
                    {l.matches
                      .map((m: Row) => m.field + " = " + m.value)
                      .join(" · ")}
                  </small>
                </article>
              ))}
            </section>
          )}
          {tab === 1 && (
            <div style={{ height: 420 }}>
              <ReactFlow
                nodes={nodes}
                edges={nodes
                  .slice(1)
                  .map((n) => ({ id: n.id, source: "0", target: n.id }))}
                fitView
              >
                <Background />
                <Controls />
              </ReactFlow>
            </div>
          )}
          {tab === 2 && (
            <>
              <h3>Attachments</h3>
              {!closed && (
                <input
                  type="file"
                  aria-label="Attach evidence"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) {
                      const form = new FormData();
                      form.set("file", f);
                      run(path + "/attachments", form);
                      e.target.value = "";
                    }
                  }}
                />
              )}
              {files.map((f) => (
                <article key={f.id}>
                  Version {f.version} · {f.actor} · {f.size} bytes ·{" "}
                  {f.verified ? "Verified" : "Failed"}
                  <pre>{f.sha256}</pre>
                  {f.previous && <small>Previous · {f.previous}</small>}
                  {!closed &&
                    !files.some((other: Row) => other.previous === f.id) && (
                      <label>
                        Add next version
                        <input
                          type="file"
                          onChange={(e) => {
                            const file = e.target.files?.[0];
                            if (file) {
                              const form = new FormData();
                              form.set("file", file);
                              run(path + "/attachments?previous=" + f.id, form);
                              e.target.value = "";
                            }
                          }}
                        />
                      </label>
                    )}
                  <button
                    onClick={() => run("attachments/" + f.id, undefined, "GET")}
                  >
                    Download as binary
                  </button>
                </article>
              ))}
              <h3>Source batches</h3>
            </>
          )}
          {tab === 2 &&
            proof.map((p) => (
              <article key={p.id}>
                <b>{p.verified ? "Verified" : "Integrity failure"} · SHA-256</b>
                <pre>{p.sha256}</pre>
                {p.actor} · {p.at}
                {user.role !== "l1" && (
                  <button onClick={() => run("raw/" + p.id, undefined, "GET")}>
                    Download full batch
                  </button>
                )}
              </article>
            ))}
          {tab === 3 &&
            d.alerts.map((a: Row) => (
              <article key={a.key}>
                <Badge v={a.severity} /> {a.id} · {a.title}
                <p>
                  {a.condition} · {a.review}
                </p>
                <small>{a.evidence.join(", ")}</small>
              </article>
            ))}
        </section>
        <div className="stack">
          <section>
            <h2>
              <NotebookPen /> Analyst notes
            </h2>
            {!closed && (
              <>
                <textarea
                  value={text}
                  onChange={(e) => edit(e.target.value)}
                  placeholder="Observation, hypothesis or closure rationale"
                />
                <div className="row">
                  {["Fact", "Hypothesis", "Close"].map((k) => (
                    <button
                      key={k}
                      disabled={!text.trim()}
                      onClick={() =>
                        run(
                          path +
                            (k === "Close" ? "/close" : "/notes?kind=" + k),
                          { note: text },
                          "POST",
                          () => edit(""),
                        )
                      }
                    >
                      {k}
                    </button>
                  ))}
                </div>
              </>
            )}
            {d.history
              .slice()
              .reverse()
              .map((h: Row, i: number) => (
                <article key={i}>
                  <small>
                    {date(h.at)} · {h.actor}
                  </small>
                  {h.action} {h.note}
                </article>
              ))}
          </section>
          <section>
            <h2>Response review</h2>
            <p>
              Simulation only. A different L2 analyst or manager must approve.
            </p>
            {!closed && (
              <button onClick={() => run(path + "/response-requests")}>
                Request containment
              </button>
            )}
            {requests
              .filter((r) => r.incident === id)
              .map((r) => (
                <article key={r.id}>
                  {r.requester} · {r.state}
                  {!closed &&
                    r.state === "Pending" &&
                    r.requester !== user.name &&
                    user.role !== "l1" && (
                      <button
                        onClick={() =>
                          run("response-requests/" + r.id + "/approve")
                        }
                      >
                        Approve simulation
                      </button>
                    )}
                </article>
              ))}
          </section>
        </div>
      </div>
      <section>
        <button
          onClick={() => run(path + "/summarize", undefined, "POST", show)}
        >
          <Sparkles /> Summarize evidence & show playbook
        </button>
        {summary && (
          <>
            <p>{summary.mode}</p>
            {summary.summary}
            <small>{summary.evidence.join(" · ")}</small>
            <p>Missing evidence · {summary.missing}</p>
            {summary.steps.map((s: string) => (
              <article key={s}>{s}</article>
            ))}
          </>
        )}
      </section>
    </>
  );
}
function Rules({ role, coverage }: { role: string; coverage: boolean }) {
  const rules: Row[] = useData("rules");
  if (coverage)
    return (
      <section>
        <h2>Technique hypotheses</h2>
        <p>
          {new Set(rules.map((r) => r.technique).filter(Boolean)).size} distinct
          mappings · Local logic only. Operational coverage unverified.
        </p>
        <div className="gridcards">
          {rules.map((r) => (
            <article key={r.id}>
              <span className="cyan">{r.technique || "Unmapped"}</span>
              <h3>{r.title}</h3>
              <small>
                {r.id} · {r.enabled ? "Enabled" : "Disabled"}
              </small>
            </article>
          ))}
        </div>
      </section>
    );
  return (
    <section>
      <h2>Detection library · {rules.length}</h2>
      {rules.map((r, i) => (
        <details key={r.id}>
          <summary>
            <Badge v={r.severity} /> {r.id} · {r.title} · v{r.version}{" "}
            {!r.enabled && "Disabled"}
          </summary>
          <p>
            {r.action} / {r.condition} · {r.review}
          </p>
          <div className="row">
            {role !== "admin" && (
              <button
                onClick={() =>
                  run("rules/" + (i + 1) + "/test", undefined, "POST", (x) =>
                    notify(x.length + " matches in local dry run"),
                  )
                }
              >
                Test
              </button>
            )}
            {["l2", "manager"].includes(role) && (
              <button
                onClick={() =>
                  run(
                    "rules/" + (i + 1) + "?enabled=" + !r.enabled,
                    undefined,
                    "PATCH",
                  )
                }
              >
                {r.enabled ? "Disable" : "Enable"}
              </button>
            )}
          </div>
        </details>
      ))}
    </section>
  );
}
function Lab() {
  const labs: Row[] = useData("scenarios");
  const [id, set] = useState(""),
    [result, show] = useState<Row>();
  const path = "replays/" + id,
    d = useData(id ? path : "", null, id && !result ? 1400 : 0);
  if (!id)
    return (
      <>
        <section>
          <header>
            <h2>Investigation practice</h2>
            <b>
              {labs.filter((l) => l.completed).length} / {labs.length} complete
            </b>
          </header>
          <progress
            aria-label="Scenarios completed"
            value={labs.filter((l) => l.completed).length}
            max={labs.length || 1}
          />
          <p>
            Choose a simulation to start the clock. Your score and evidence
            guide appear after submission.
          </p>
        </section>
        <div className="gridcards">
          {labs.map((x) => (
            <section key={x.id}>
              <small>
                LAB-{String(x.id).padStart(3, "0")} / {x.difficulty}{" "}
                {x.completed && "· Completed"}
              </small>
              <h2>{x.title}</h2>
              <button
                onClick={() => run("replays?i=" + x.id, undefined, "POST", set)}
              >
                <PlayCircle /> Start lab
              </button>
            </section>
          ))}
        </div>
      </>
    );
  if (!d) return <p>Loading…</p>;
  return (
    <>
      <header>
        <button
          onClick={() => {
            set("");
            show(undefined);
          }}
        >
          <ArrowLeft /> Labs
        </button>
        <b>
          LAB {d.i} · {date(d.events.at(-1).timestamp)} UTC
        </b>
      </header>
      <div className="split">
        <section>
          <header>
            <h2>
              Evidence · {d.events.length} / {d.total}
            </h2>
            {!result && (
              <div className="row">
                <button
                  onClick={() =>
                    run(path + (d.state === "Playing" ? "/pause" : "/resume"))
                  }
                >
                  {d.state === "Playing" ? "Pause" : "Resume"}
                </button>
                <button onClick={() => run(path + "/step")}>Step</button>
              </div>
            )}
          </header>
          <p>One minute every three seconds. Select relevant evidence.</p>
          {d.events.map((e: Row) => (
            <article key={e.event_id}>
              <label>
                <input
                  disabled={!!result}
                  form="assessment"
                  type="checkbox"
                  name="evidence"
                  value={e.event_id}
                />{" "}
                {e.event_id} · {e.action} · {e.status}
              </label>
              <details>
                <summary>
                  {date(e.timestamp)} · {e.user}
                </summary>
                <pre>{pretty(e)}</pre>
              </details>
            </article>
          ))}
        </section>
        <section>
          {result ? (
            <>
              <h1>{result.total} / 100</h1>
              {Object.entries(result.marks).map(([k, v]: any) => (
                <article key={k}>
                  {k} · {v}
                </article>
              ))}
              <p>
                {result.kind} / {result.level}
              </p>
              {result.expected.join(" · ")}
              {result.guide.map((s: string) => (
                <p key={s}>{s}</p>
              ))}
              <button
                onClick={() => {
                  const a = document.createElement("a");
                  a.href = URL.createObjectURL(new Blob([pretty(result)]));
                  a.download = "assessment.json";
                  a.click();
                }}
              >
                Export assessment
              </button>
            </>
          ) : (
            <form
              id="assessment"
              onSubmit={(e) => {
                e.preventDefault();
                const f = new FormData(e.currentTarget);
                run(
                  path + "/submit",
                  {
                    ...Object.fromEntries(f),
                    evidence: f.getAll("evidence"),
                    escalate: f.has("escalate"),
                  },
                  "POST",
                  show,
                );
              }}
            >
              <h2>Submit findings</h2>
              <label>
                Classification
                <select name="kind">
                  {["identity", "email", "data", "endpoint", "benign"].map(
                    (x) => (
                      <option key={x}>{x}</option>
                    ),
                  )}
                </select>
              </label>
              <label>
                Weighted risk
                <select name="level">
                  {["Low", "Medium", "High", "Critical"].map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
              </label>
              {["scope", "gaps", "next_step", "report"].map((k) => (
                <label key={k}>
                  {k.replace("_", " ")}
                  <textarea
                    name={k}
                    required
                    maxLength={k === "report" ? 3000 : 500}
                  />
                </label>
              ))}
              <label>
                <input type="checkbox" name="escalate" /> Escalate
              </label>
              <button
                className="primary"
                disabled={d.events.length !== d.total}
              >
                Submit investigation
              </button>
            </form>
          )}
        </section>
      </div>
    </>
  );
}
function Reports({ cases }: { cases: Row[] }) {
  const reports: Row[] = useData("reports");
  return (
    <>
      <section>
        <h2>Generate incident report</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            run("incidents/" + f.get("id") + "/reports?fmt=" + f.get("fmt"));
          }}
        >
          <select name="id">
            {cases.map((c) => (
              <option value={c.id} key={c.id}>
                {c.title} · {c.user}
              </option>
            ))}
          </select>
          <select name="fmt">
            {["pdf", "json", "csv", "md"].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          <button disabled={!cases.length}>Generate</button>
        </form>
      </section>
      <section>
        <h2>Report archive</h2>
        {reports.map((r) => (
          <article key={r.id}>
            <button
              onClick={() =>
                run("reports/" + r.id + "/download", undefined, "GET")
              }
            >
              <Download />
              {r.incident} · {r.fmt}
            </button>
            <small>
              {r.author} · {r.at}
            </small>
          </article>
        ))}
      </section>
    </>
  );
}
function Admin({ user }: { user: Row }) {
  const users: Row[] = useData("users"),
    audit: Row[] = useData("audit");
  return (
    <>
      <section>
        <h2>Local intelligence</h2>
        <p>
          Exact matches for the selected environment. The next accepted import
          triggers evaluation.
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const f = e.currentTarget;
            const ip = String(new FormData(f).get("indicator")).trim();
            run(
              "intel?ip=" +
                encodeURIComponent(ip) +
                "&expires=" +
                (Math.floor(Date.now() / 1000) + 86400),
              undefined,
              "POST",
              () => {
                f.reset();
                notify("Saved for 24 hours");
              },
            );
          }}
        >
          <input
            aria-label="Local indicator"
            name="indicator"
            required
            placeholder="IP, domain or SHA-256"
          />
          <button>Add for 24 hours</button>
        </form>
      </section>
      <section>
        <h2>Accounts</h2>
        {users.map((u) => (
          <header key={u.name}>
            <p>
              {u.name} / {u.role}
            </p>
            {user.name !== u.name && (
              <button
                onClick={() =>
                  run(
                    "users/" + u.name + "?active=" + !u.active,
                    undefined,
                    "PATCH",
                  )
                }
              >
                {u.active ? "Disable" : "Enable"}
              </button>
            )}
          </header>
        ))}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const f = e.currentTarget;
            run("users", Object.fromEntries(new FormData(f)), "POST", () =>
              f.reset(),
            );
          }}
        >
          <input required name="name" placeholder="Username" />
          <input
            type="password"
            required
            minLength={14}
            name="password"
            placeholder="14+ characters"
          />
          <select name="role">
            {["l1", "l2", "manager", "admin"].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          <button>Create account</button>
        </form>
      </section>
      <section>
        <h2>Recent audit activity</h2>
        {audit.map((a, i) => (
          <article key={i}>
            {a.at} · {a.actor} · {a.action} · {a.ref} · {a.scope}
          </article>
        ))}
      </section>
    </>
  );
}
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    <App />
  </QueryClientProvider>,
);
