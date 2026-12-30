import { Canvas, useFrame } from "@react-three/fiber";
import { OrbitControls, Html } from "@react-three/drei";
import { useMemo, useRef, useState, useEffect } from "react";
import * as THREE from "three";
import type { Finding } from "../types";

const SEV_COLOR: Record<string, string> = {
  critical: "#ff5c5c",
  high: "#ff9a3c",
  medium: "#f0c040",
  low: "#7d8a96",
  info: "#5fd4e0",
};

const SEV_SIZE: Record<string, number> = {
  critical: 0.22,
  high: 0.18,
  medium: 0.14,
  low: 0.11,
  info: 0.09,
};

function isErrorFinding(f: Finding): boolean {
  return /-error$/i.test(f.id || "") || /failed|could not/i.test(f.title || "");
}

const PHASE_META: Record<string, { findingPhase: string; label: string }> = {
  recon: { findingPhase: "Reconnaissance", label: "Recon" },
  tls: { findingPhase: "TLS audit", label: "TLS" },
  webconfig: { findingPhase: "Web configuration", label: "Web config" },
  active: { findingPhase: "Active checks", label: "Active" },
  deep: { findingPhase: "Deep checks", label: "Deep" },
  takeover: { findingPhase: "Subdomain takeover", label: "Takeover" },
  github: { findingPhase: "Exposure", label: "Exposure" },
};

const PHASE_ORDER = ["Reconnaissance", "TLS audit", "Web configuration", "Active checks", "Deep checks", "Subdomain takeover", "Exposure"];

function progressToPhase(p?: string): string | null {
  if (!p) return null;
  const s = p.toLowerCase();
  if (s.includes("tls")) return "TLS audit";
  if (s.includes("web config")) return "Web configuration";
  if (s.includes("active")) return "Active checks";
  if (s.includes("takeover")) return "Subdomain takeover";
  if (s.includes("github") || s.includes("exposure")) return "Exposure";
  if (s.includes("storing") || s.includes("queued") || s.includes("done")) return null;
  if (s.includes("recon") || s.includes("port") || s.includes("crawl") || s.includes("dns") || s.includes("subdomain")) return "Reconnaissance";
  return null;
}

interface PhaseAnchor { phase: string; label: string; pos: [number, number, number]; angle: number }

interface Layout {
  phaseAnchors: PhaseAnchor[];
  nodes: { finding: Finding; pos: [number, number, number]; phase: string }[];
}

function buildLayout(phases: { key: string; findingPhase: string; label: string }[], grouped: Record<string, Finding[]>): Layout {
  const N = Math.max(phases.length, 1);
  const step = (Math.PI * 2) / N;
  const phaseRadius = 4.0;
  const phaseAnchors: PhaseAnchor[] = phases.map((ph, i) => {
    const angle = i * step - Math.PI / 2;
    return { phase: ph.findingPhase, label: ph.label, pos: [Math.cos(angle) * phaseRadius, 0, Math.sin(angle) * phaseRadius], angle };
  });
  const nodes: { finding: Finding; pos: [number, number, number]; phase: string }[] = [];
  phases.forEach((ph, pi) => {
    const anchor = phaseAnchors[pi];
    const flist = grouped[ph.findingPhase] || [];
    if (!flist.length) return;
    const sector = step;
    const half = sector * 0.42;
    const rows = Math.ceil(flist.length / 6);
    let idx = 0;
    for (let r = 0; r < rows; r++) {
      const remaining = flist.length - r * 6;
      const inRow = Math.min(6, remaining);
      const radius = phaseRadius + 1.3 + r * 0.95;
      for (let j = 0; j < inRow; j++) {
        const t = inRow === 1 ? 0 : (j / (inRow - 1)) * 2 - 1;
        const localAngle = t * half;
        const angle = anchor.angle + localAngle;
        const y = (r - (rows - 1) / 2) * 0.35;
        nodes.push({
          finding: flist[idx],
          pos: [Math.cos(angle) * radius, y, Math.sin(angle) * radius],
          phase: ph.findingPhase,
        });
        idx++;
      }
    }
  });
  return { phaseAnchors, nodes };
}

interface Props {
  findings: Finding[];
  selectedId?: string | null;
  onSelect: (f: Finding | null) => void;
  loading?: boolean;
  progress?: string;
  phaseKeys?: string[];
  domain?: string;
}

function CameraRig({ controlsRef, layout, selectedId }: { controlsRef: any; layout: Layout; selectedId?: string | null }) {
  useFrame(() => {
    if (!controlsRef.current) return;
    const node = selectedId ? layout.nodes.find((n) => n.finding.id === selectedId) : null;
    const target = node ? node.pos : [0, 0, 0];
    const t = controlsRef.current.target;
    t.x += (target[0] - t.x) * 0.08;
    t.y += (target[1] - t.y) * 0.08;
    t.z += (target[2] - t.z) * 0.08;
  });
  return null;
}

export default function Scene3D({ findings, selectedId, onSelect, loading, progress, phaseKeys, domain }: Props) {
  const reducedMotion = useMemo(
    () => typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    []
  );
  const [userInteracted, setUserInteracted] = useState(false);
  const controlsRef = useRef<any>(null);
  const replayRef = useRef(0);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [sevFilter, setSevFilter] = useState<Set<string>>(new Set());
  const [playing, setPlaying] = useState(false);

  const phases = useMemo(() => {
    const keys = phaseKeys && phaseKeys.length ? phaseKeys : ["recon", "tls", "webconfig", "active", "github"];
    const list = keys.map((k) => ({ key: k, findingPhase: PHASE_META[k].findingPhase, label: PHASE_META[k].label }));
    const known = new Set(list.map((p) => p.findingPhase));
    const present = new Set((findings || []).map((f) => f.phase || "Other"));
    if ([...present].some((p) => !known.has(p))) list.push({ key: "other", findingPhase: "Other", label: "Other" });
    return list;
  }, [phaseKeys, findings]);

  const grouped = useMemo(() => {
    const m: Record<string, Finding[]> = {};
    for (const f of findings || []) {
      const ph = f.phase || "Other";
      (m[ph] ||= []).push(f);
    }
    return m;
  }, [findings]);

  const layout = useMemo(() => buildLayout(phases, grouped), [phases, grouped]);

  const activePhase = progressToPhase(progress);
  const activeIndex = activePhase ? PHASE_ORDER.indexOf(activePhase) : -1;

  const finishedPhases = useMemo(() => {
    const set = new Set<string>();
    if (!loading && (findings || []).length > 0) {
      phases.forEach((p) => set.add(p.findingPhase));
    } else if (loading && activeIndex >= 0) {
      PHASE_ORDER.forEach((ph, i) => {
        if (i < activeIndex) set.add(ph);
      });
    }
    return set;
  }, [loading, findings, phases, activeIndex]);

  const sphereGeo = useMemo(() => new THREE.SphereGeometry(1, 16, 16), []);
  const torusGeo = useMemo(() => new THREE.TorusGeometry(1, 0.06, 8, 32), []);

  const isEmpty = !loading && (!findings || findings.length === 0);
  useEffect(() => {
    if (!playing || isEmpty || loading) return;
    const nodes = layout.nodes;
    if (!nodes.length) return;
    const id = window.setInterval(() => {
      replayRef.current = (replayRef.current + 1) % nodes.length;
      onSelect(nodes[replayRef.current].finding);
    }, 1300);
    return () => window.clearInterval(id);
  }, [playing, isEmpty, loading, layout.nodes, onSelect]);
  const autoRotate = !reducedMotion && !userInteracted && !loading && (findings || []).length > 0;

  return (
    <div style={{ position: "relative", width: "100%", height: "100%" }}>
      <Canvas
        camera={{ position: [0, 7, 11], fov: 45 }}
        onPointerMissed={() => onSelect(null)}
        gl={{ antialias: true, alpha: false, powerPreference: "low-power" }}
        dpr={[1, 1.5]}
      >
        <color attach="background" args={["#0b0d10"]} />
        <ambientLight intensity={0.35} />
        <pointLight position={[6, 8, 6]} intensity={0.7} />
        <pointLight position={[-6, 4, -6]} intensity={0.3} color="#5fd4e0" />

        {(!isEmpty) && (
        <SceneContent
          layout={layout}
          selectedId={selectedId}
          hoveredId={hoveredId}
          setHoveredId={setHoveredId}
          onSelect={onSelect}
          loading={!!loading}
          activePhase={activePhase}
          finishedPhases={finishedPhases}
          reducedMotion={reducedMotion}
          domain={domain}
          sevFilter={sevFilter}
          sphereGeo={sphereGeo}
          torusGeo={torusGeo}
        />
        )}

        <CameraRig controlsRef={controlsRef} layout={layout} selectedId={selectedId} />
        <OrbitControls
          ref={controlsRef}
          enableDamping={true}
          dampingFactor={0.08}
          enablePan={true}
          enableZoom={true}
          enableRotate={true}
          mouseButtons={{ LEFT: 0, MIDDLE: 1, RIGHT: 2 }}
          autoRotate={autoRotate}
          autoRotateSpeed={0.4}
          minDistance={4}
          maxDistance={22}
          onStart={() => setUserInteracted(true)}
        />
      </Canvas>

      <button
        onClick={() => {
          if (controlsRef.current) controlsRef.current.reset();
          setUserInteracted(false);
        }}
        style={{ position: "absolute", top: 12, right: 12, fontSize: 12, padding: "6px 10px", zIndex: 5 }}
      >
        Reset view
      </button>

      {!isEmpty && !loading && (findings || []).length > 0 && (
        <button
          onClick={() => {
            setPlaying((p) => !p);
            if (!playing) {
              replayRef.current = 0;
              if (layout.nodes.length) onSelect(layout.nodes[0].finding);
            }
          }}
          style={{ position: "absolute", bottom: 12, right: 12, fontSize: 12, padding: "6px 10px", zIndex: 5 }}
        >
          {playing ? "Pause replay" : "Replay scan"}
        </button>
      )}

      {isEmpty && (
        <div style={{ position: "absolute", inset: 0, display: "flex", alignItems: "center", justifyContent: "center", pointerEvents: "none", zIndex: 4 }}>
          <div style={{ background: "#161a20cc", border: "1px solid #232832", borderRadius: 8, padding: "12px 18px", color: "#8b949e", fontSize: 14 }}>
            Run a scan to see the map
          </div>
        </div>
      )}

      {loading && (
        <div style={{ position: "absolute", top: 12, left: 12, background: "#161a20cc", border: "1px solid #232832", borderRadius: 8, padding: "8px 12px", fontSize: 12, color: "#e6edf3", zIndex: 4 }}>
          {progress || "Scanning..."}
        </div>
      )}

      {!isEmpty && (
        <div style={{ position: "absolute", top: 12, left: 12, background: "#161a20cc", border: "1px solid #232832", borderRadius: 8, padding: "8px 12px", fontSize: 11, color: "#e6edf3", zIndex: 4, maxWidth: 220 }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Phases</div>
          {phases.map((ph) => {
            const cnt = (grouped[ph.findingPhase] || []).length;
            return (
              <div key={ph.key} style={{ display: "flex", justifyContent: "space-between", gap: 8, color: "#8b949e" }}>
                <span>{ph.label}</span>
                <span style={{ color: "#e6edf3" }}>{cnt}</span>
              </div>
            );
          })}
          <div style={{ borderTop: "1px solid #232832", marginTop: 4, paddingTop: 4, display: "flex", justifyContent: "space-between" }}>
            <span>Total</span>
            <span>{(findings || []).length}</span>
          </div>
        </div>
      )}

      {!isEmpty && (
        <div style={{ position: "absolute", bottom: 12, left: 12, background: "#161a20cc", border: "1px solid #232832", borderRadius: 8, padding: "8px 12px", fontSize: 11, color: "#e6edf3", zIndex: 4 }}>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Severity</div>
          {[
            { color: "#ff5c5c", key: "critical", label: "Critical" },
            { color: "#ff9a3c", key: "high", label: "High" },
            { color: "#f0c040", key: "medium", label: "Medium" },
            { color: "#7d8a96", key: "low", label: "Low" },
            { color: "#5fd4e0", key: "info", label: "Info" },
          ].map((x) => {
            const on = sevFilter.size === 0 || sevFilter.has(x.key);
            return (
            <div key={x.label} onClick={() => {
              setSevFilter((prev) => {
                const next = new Set(prev);
                if (prev.size === 0) {
                  // activate only this
                  return new Set([x.key]);
                }
                if (next.has(x.key)) next.delete(x.key); else next.add(x.key);
                if (next.size === 5 || next.size === 0) return new Set();
                return next;
              });
            }} style={{ display: "flex", alignItems: "center", gap: 6, color: on ? "#e6edf3" : "#555", cursor: "pointer", opacity: on ? 1 : 0.4 }}>
              <span style={{ width: 10, height: 10, borderRadius: "50%", background: x.color, display: "inline-block" }} />
              <span>{x.label}</span>
            </div>
          );})}
          <div style={{ display: "flex", alignItems: "center", gap: 6, color: "#8b949e", marginTop: 2 }}>
            <span style={{ width: 10, height: 10, borderRadius: "50%", border: "1.5px solid #6b7280", display: "inline-block" }} />
            <span>Error</span>
          </div>
        </div>
      )}
    </div>
  );
}

interface SceneContentProps {
  layout: Layout;
  selectedId?: string | null;
  hoveredId: string | null;
  setHoveredId: (id: string | null) => void;
  onSelect: (f: Finding | null) => void;
  loading: boolean;
  activePhase: string | null;
  finishedPhases: Set<string>;
  reducedMotion: boolean;
  domain?: string;
  sevFilter: Set<string>;
  sphereGeo: THREE.SphereGeometry;
  torusGeo: THREE.TorusGeometry;
}

function SceneContent({
  layout,
  selectedId,
  hoveredId,
  setHoveredId,
  onSelect,
  loading,
  activePhase,
  finishedPhases,
  reducedMotion,
  domain,
  sevFilter,
  sphereGeo,
  torusGeo,
}: SceneContentProps) {
  const pulseRef = useRef<THREE.Mesh>(null);
  const activeAnchor = layout.phaseAnchors.find((a) => a.phase === activePhase) || null;

  useFrame((state) => {
    if (pulseRef.current && activeAnchor) {
      const p = (Math.sin(state.clock.getElapsedTime() * 2.2) * 0.5 + 0.5);
      pulseRef.current.position.set(activeAnchor.pos[0] * p, activeAnchor.pos[1] * p, activeAnchor.pos[2] * p);
      pulseRef.current.visible = true;
      const s = 0.08 + 0.04 * Math.sin(state.clock.getElapsedTime() * 4);
      pulseRef.current.scale.setScalar(s);
    } else if (pulseRef.current) {
      pulseRef.current.visible = false;
    }
  });

  const findingPhaseMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const n of layout.nodes) m.set(n.finding.id, n.phase);
    return m;
  }, [layout.nodes]);

  const selectedPhase = selectedId ? findingPhaseMap.get(selectedId) : null;

  return (
    <>
      <mesh position={[0, 0, 0]} geometry={sphereGeo} scale={0.7}>
        <meshStandardMaterial color="#5fd4e0" emissive="#5fd4e0" emissiveIntensity={0.4} />
      </mesh>
      {domain && (
        <Html distanceFactor={12} position={[0, 1.0, 0]} center>
          <div style={{ color: "#5fd4e0", fontSize: 12, fontWeight: 600, whiteSpace: "nowrap", pointerEvents: "none" }}>
            {domain}
          </div>
        </Html>
      )}

      {layout.phaseAnchors.map((a) => {
        const highlight = a.phase === activePhase || finishedPhases.has(a.phase);
        return (
          <line key={"hubline-" + a.phase}>
            <bufferGeometry>
              <bufferAttribute attach="attributes-position" args={[new Float32Array([0, 0, 0, a.pos[0], a.pos[1], a.pos[2]]), 3]} />
            </bufferGeometry>
            <lineBasicMaterial color={highlight ? "#2a8a94" : "#232832"} transparent opacity={highlight ? 0.9 : 0.5} />
          </line>
        );
      })}

      {layout.phaseAnchors.map((a) => (
        <PhaseAnchor
          key={"anchor-" + a.phase}
          anchor={a}
          active={a.phase === activePhase}
          finished={finishedPhases.has(a.phase)}
          reducedMotion={reducedMotion}
          sphereGeo={sphereGeo}
          torusGeo={torusGeo}
        />
      ))}

      <mesh ref={pulseRef} visible={false}>
        <sphereGeometry args={[0.12, 12, 12]} />
        <meshBasicMaterial color="#5fd4e0" transparent opacity={0.9} />
      </mesh>

      {layout.nodes.map((n) => {
        if (sevFilter.size > 0 && !sevFilter.has(n.finding.severity)) return null;
        const anchor = layout.phaseAnchors.find((a) => a.phase === n.phase);
        if (!anchor) return null;
        const isHover = hoveredId === n.finding.id;
        const isSel = selectedId === n.finding.id;
        const phaseActive = n.phase === activePhase;
        const bright = isHover || isSel || phaseActive;
        return (
          <line key={"flink-" + n.finding.id}>
            <bufferGeometry>
              <bufferAttribute
                attach="attributes-position"
                args={[new Float32Array([anchor.pos[0], anchor.pos[1], anchor.pos[2], n.pos[0], n.pos[1], n.pos[2]]), 3]}
              />
            </bufferGeometry>
            <lineBasicMaterial color={bright ? "#5fd4e0" : "#232832"} transparent opacity={bright ? 0.9 : 0.35} />
          </line>
        );
      })}

      {layout.nodes.map((n) => {
        if (sevFilter.size > 0 && !sevFilter.has(n.finding.severity)) return null;
        const isHover = hoveredId === n.finding.id;
        const isSel = selectedId === n.finding.id;
        const breathing = n.phase === activePhase && loading;
        return (
          <Node
            key={n.finding.id}
            finding={n.finding}
            pos={n.pos}
            selected={isSel}
            hovered={isHover}
            onHover={setHoveredId}
            onSelect={onSelect}
            sphereGeo={sphereGeo}
            breathing={breathing}
            reducedMotion={reducedMotion}
            showLabel={layout.nodes.length <= 40 || isSel || isHover}
          />
        );
      })}

      {selectedPhase && layout.phaseAnchors
        .filter((a) => a.phase === selectedPhase)
        .map((a) => (
          <mesh key={"selring-" + a.phase} position={a.pos} rotation={[Math.PI / 2, 0, 0]}>
            <torusGeometry args={[0.5, 0.04, 8, 32]} />
            <meshBasicMaterial color="#5fd4e0" transparent opacity={0.6} />
          </mesh>
        ))}
    </>
  );
}

function PhaseAnchor({ anchor, active, finished, reducedMotion, sphereGeo, torusGeo }: {
  anchor: PhaseAnchor;
  active: boolean;
  finished: boolean;
  reducedMotion: boolean;
  sphereGeo: THREE.SphereGeometry;
  torusGeo: THREE.TorusGeometry;
}) {
  const meshRef = useRef<THREE.Mesh>(null);
  useFrame((state) => {
    if (!meshRef.current) return;
    if (active && !reducedMotion) {
      const s = 1 + 0.18 * Math.sin(state.clock.getElapsedTime() * 3);
      meshRef.current.scale.setScalar(0.28 * s);
    } else {
      meshRef.current.scale.setScalar(0.28);
    }
  });
  return (
    <group position={anchor.pos}>
      <mesh ref={meshRef} geometry={sphereGeo} scale={0.28}>
        <meshStandardMaterial color={active ? "#5fd4e0" : "#2a8a94"} emissive="#5fd4e0" emissiveIntensity={active ? 0.6 : 0.15} />
      </mesh>
      <Html distanceFactor={12} position={[0, 0.55, 0]} center>
        <div style={{ color: "#5fd4e0", fontSize: 12, fontWeight: 600, whiteSpace: "nowrap", pointerEvents: "none" }}>
          {anchor.label}
        </div>
      </Html>
      {finished && (
        <mesh geometry={torusGeo} scale={[0.5, 0.5, 0.5]} rotation={[Math.PI / 2, 0, 0]}>
          <meshBasicMaterial color="#5fd4e0" transparent opacity={0.7} />
        </mesh>
      )}
      {finished && (
        <Html distanceFactor={12} position={[0, -0.55, 0]} center>
          <div style={{ color: "#5fd4e0", fontSize: 11, pointerEvents: "none" }}>done</div>
        </Html>
      )}
    </group>
  );
}

function Node({ finding, pos, selected, hovered, onHover, onSelect, sphereGeo, breathing, reducedMotion, showLabel }: {
  finding: Finding;
  pos: [number, number, number];
  selected: boolean;
  hovered: boolean;
  onHover: (id: string | null) => void;
  onSelect: (f: Finding | null) => void;
  sphereGeo: THREE.SphereGeometry;
  breathing: boolean;
  reducedMotion: boolean;
  showLabel: boolean;
}) {
  const meshRef = useRef<THREE.Mesh>(null);
  const err = isErrorFinding(finding);
  const color = err ? "#6b7280" : (SEV_COLOR[finding.severity] || "#8b949e");
  const size = err ? 0.13 : (SEV_SIZE[finding.severity] || 0.11);

  useFrame((state) => {
    if (!meshRef.current) return;
    if (breathing && !reducedMotion) {
      const s = 1 + 0.12 * Math.sin(state.clock.getElapsedTime() * 3);
      meshRef.current.scale.setScalar(size * s);
    } else {
      const target = selected ? size * 1.3 : hovered ? size * 1.15 : size;
      meshRef.current.scale.setScalar(target);
    }
  });

  const label = (finding.title || "").slice(0, 20);

  return (
    <group position={pos}>
      <mesh
        ref={meshRef}
        geometry={sphereGeo}
        scale={size}
        onClick={(e) => { e.stopPropagation(); onSelect(finding); }}
        onPointerOver={(e) => { e.stopPropagation(); onHover(finding.id); }}
        onPointerOut={() => onHover(null)}
      >
        {err ? (
          <meshStandardMaterial color={color} wireframe emissive={color} emissiveIntensity={selected || hovered ? 0.4 : 0.05} />
        ) : (
          <meshStandardMaterial color={color} emissive={color} emissiveIntensity={selected || hovered ? 0.8 : 0.25} />
        )}
      </mesh>
      {showLabel && (
      <Html distanceFactor={12} position={[0, -size - 0.14, 0]} center>

        <div style={{
          color: selected || hovered ? "#e6edf3" : "#8b949e",
          fontSize: 11,
          whiteSpace: "nowrap",
          pointerEvents: "none",
          background: "rgba(11,13,16,0.65)",
          padding: "1px 4px",
          borderRadius: 3,
          maxWidth: 140,
          overflow: "hidden",
          textOverflow: "ellipsis",
        }}>
          {label}{err ? " (error)" : ""}
        </div>
      </Html>
      )}
      {hovered && (
        <Html distanceFactor={12} position={[0, size + 0.35, 0]} center>
          <div style={{
            color: "#e6edf3", fontSize: 10, pointerEvents: "none",
            background: "rgba(11,13,16,0.9)", border: "1px solid #2a303a",
            padding: "4px 6px", borderRadius: 4, maxWidth: 200,
          }}>
            <div style={{ fontWeight: 600 }}>{finding.severity.toUpperCase()}</div>
            <div style={{ color: "#8b949e" }}>{(finding.detail || "").slice(0, 90)}</div>
          </div>
        </Html>
      )}
      {(selected || hovered) && (
        <Html distanceFactor={12} position={[0, size + 0.22, 0]} center>
          <div style={{ color: "#e6edf3", fontSize: 10, whiteSpace: "nowrap", pointerEvents: "none" }}>
            {finding.severity.toUpperCase()}
          </div>
        </Html>
      )}
    </group>
  );
}
