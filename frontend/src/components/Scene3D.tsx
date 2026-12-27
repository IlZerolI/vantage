import { Canvas } from "@react-three/fiber";
import { OrbitControls, Html } from "@react-three/drei";
import { useMemo, useState } from "react";
import type { Finding } from "../types";

const SEV_COLOR: Record<string, string> = {
  critical: "#ff5c5c",
  high: "#ff9a3c",
  medium: "#f0c040",
  low: "#5fd4e0",
  info: "#8b949e",
};

const SEV_SIZE: Record<string, number> = {
  critical: 0.28,
  high: 0.22,
  medium: 0.16,
  low: 0.12,
  info: 0.1,
};

function positions(n: number, radius: number) {
  const pts: [number, number, number][] = [];
  const count = Math.max(n, 1);
  const golden = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < count; i++) {
    const y = 1 - (i / (count - 1 || 1)) * 2;
    const r = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = golden * i;
    pts.push([Math.cos(theta) * r * radius, y * radius, Math.sin(theta) * r * radius]);
  }
  return pts;
}

function Node({ finding, pos, onSelect }: { finding: Finding; pos: [number, number, number]; onSelect: (f: Finding) => void }) {
  const [hover, setHover] = useState(false);
  const color = SEV_COLOR[finding.severity] || "#8b949e";
  const size = SEV_SIZE[finding.severity] || 0.12;
  return (
    <group position={pos}>
      <mesh
        onClick={(e) => { e.stopPropagation(); onSelect(finding); }}
        onPointerOver={() => setHover(true)}
        onPointerOut={() => setHover(false)}
      >
        <sphereGeometry args={[size, 24, 24]} />
        <meshStandardMaterial color={color} emissive={color} emissiveIntensity={hover ? 0.6 : 0.2} />
      </mesh>
      {hover && (
        <Html distanceFactor={10}>
          <div style={{ background: "#161a20", border: "1px solid #232832", padding: "4px 8px", borderRadius: 4, fontSize: 11, whiteSpace: "nowrap", color: "#e6edf3" }}>
            {finding.title}
          </div>
        </Html>
      )}
      <line>
        <bufferGeometry>
          <bufferAttribute
            attach="attributes-position"
            args={[new Float32Array([0, 0, 0, -pos[0], -pos[1], -pos[2]]), 3]}
          />
        </bufferGeometry>
        <lineBasicMaterial color="#232832" transparent opacity={0.6} />
      </line>
    </group>
  );
}

export default function Scene3D({ findings, onSelect }: { findings: Finding[]; onSelect: (f: Finding) => void }) {
  const pts = useMemo(() => positions(findings.length || 1, 3.2), [findings.length]);
  return (
    <Canvas camera={{ position: [0, 0, 8], fov: 50 }}>
      <ambientLight intensity={0.4} />
      <pointLight position={[5, 5, 5]} intensity={0.8} />
      <mesh>
        <sphereGeometry args={[0.5, 32, 32]} />
        <meshStandardMaterial color="#5fd4e0" emissive="#5fd4e0" emissiveIntensity={0.3} />
      </mesh>
      {findings.map((f, i) => (
        <Node key={f.id + "-" + i} finding={f} pos={pts[i]} onSelect={onSelect} />
      ))}
      <OrbitControls enablePan={false} />
    </Canvas>
  );
}
