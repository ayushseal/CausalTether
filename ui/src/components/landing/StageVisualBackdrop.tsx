import stage01 from "../../assets/stages/stage-01.jpg";
import stage02 from "../../assets/stages/stage-02.jpg";
import stage03 from "../../assets/stages/stage-03.jpg";
import stage04 from "../../assets/stages/stage-04.jpg";
import stage05 from "../../assets/stages/stage-05.jpg";

interface StageVisualBackdropProps {
  /** Continuous scroll progress in [0, 4] across Stages 01 to 05 */
  progress: number;
}

interface StageLayerMeta {
  id: number;
  src: string;
  objectPosition: string;
  enterTx: number;
  exitTx: number;
  enterTy: number;
  exitTy: number;
  enterScale: number;
  restScale: number;
  exitScale: number;
  isVisorCrop?: boolean;
}

const STAGES: readonly StageLayerMeta[] = [
  {
    id: 1,
    src: stage01,
    objectPosition: "50% 34%",
    enterTx: 0,
    exitTx: 9,
    enterTy: 0,
    exitTy: -1.5,
    enterScale: 1.0,
    restScale: 1.01,
    exitScale: 1.06,
  },
  {
    id: 2,
    src: stage02,
    objectPosition: "62% 38%",
    enterTx: -5,
    exitTx: -14,
    enterTy: 0,
    exitTy: 1.5,
    enterScale: 1.06,
    restScale: 1.02,
    exitScale: 1.05,
  },
  {
    id: 3,
    src: stage03,
    objectPosition: "36% 40%",
    enterTx: 8,
    exitTx: 6,
    enterTy: 2,
    exitTy: -12,
    enterScale: 1.05,
    restScale: 1.02,
    exitScale: 1.24,
  },
  {
    id: 4,
    src: stage04,
    objectPosition: "50% 24%",
    enterTx: 0,
    exitTx: 0,
    enterTy: -5,
    exitTy: 6,
    enterScale: 1.16,
    restScale: 1.05,
    exitScale: 0.92,
    isVisorCrop: true,
  },
  {
    id: 5,
    src: stage05,
    objectPosition: "50% 38%",
    enterTx: 0,
    exitTx: 0,
    enterTy: -3,
    exitTy: 0,
    enterScale: 1.09,
    restScale: 1.01,
    exitScale: 1.01,
  },
];

function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

function smoothstep(t: number): number {
  const c = Math.max(0, Math.min(1, t));
  return c * c * (3 - 2 * c);
}

/**
 * Scroll-choreographed 5-pose backdrop using A-over-B dissolve and matched
 * camera-tracking motion between consecutive chapters.
 */
export function StageVisualBackdrop({ progress }: StageVisualBackdropProps) {
  const clamped = Math.max(0, Math.min(4, progress));
  const baseIdx = Math.min(3, Math.floor(clamped));
  const rawFrac = clamped - baseIdx;
  // Plateau cleanly at each chapter rest (0..0.22 and 0.78..1.0) so resting stages never ghost neighbors
  const crossWindow = Math.max(0, Math.min(1, (rawFrac - 0.22) / 0.56));
  const blend = smoothstep(crossWindow);

  const visibleIndices =
    blend <= 0.002
      ? [baseIdx]
      : blend >= 0.998
        ? [baseIdx + 1]
        : [baseIdx, baseIdx + 1];

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-10 overflow-hidden"
      style={{ backgroundColor: "var(--color-stage-ground)" }}
    >
      {visibleIndices.map((idx) => {
        const stage = STAGES[idx]!;
        const isIncoming = idx > baseIdx;
        const opacity = isIncoming ? blend : 1;

        const t = isIncoming ? blend : rawFrac;
        const tx = isIncoming
          ? lerp(stage.enterTx, 0, t)
          : lerp(0, stage.exitTx, t);
        const ty = isIncoming
          ? lerp(stage.enterTy, 0, t)
          : lerp(0, stage.exitTy, t);
        const scale = isIncoming
          ? lerp(stage.enterScale, stage.restScale, t)
          : lerp(stage.restScale, stage.exitScale, t);

        return (
          <div
            key={stage.id}
            className="absolute inset-0 will-change-transform"
            style={{
              opacity,
              transform: `translate3d(${tx.toFixed(2)}vw, ${ty.toFixed(2)}vh, 0) scale(${scale.toFixed(3)})`,
              maskImage: stage.isVisorCrop
                ? "var(--stage-visor-mask)"
                : "var(--stage-mask)",
            }}
          >
            <img
              src={stage.src}
              alt=""
              decoding="async"
              className="h-full w-full object-cover"
              style={{ objectPosition: stage.objectPosition }}
            />
          </div>
        );
      })}

      {/* Subtle architectural hairline horizon along bottom edge (zero hard fill partition) */}
      <svg
        viewBox="0 0 1440 160"
        preserveAspectRatio="none"
        className="pointer-events-none absolute bottom-0 left-0 right-0 h-28 w-full opacity-25"
      >
        <path
          d="M0 160 L0 112 L160 72 L320 120 L480 86 L620 132 L820 134 L980 88 L1160 118 L1310 68 L1440 105 L1440 160"
          fill="none"
          stroke="var(--color-rule)"
          strokeWidth="1"
        />
        <path
          d="M160 72 L240 160 M320 120 L410 160 M480 86 L540 160 M980 88 L910 160 M1160 118 L1080 160 M1310 68 L1240 160"
          stroke="var(--color-rule)"
          strokeOpacity="0.65"
          strokeWidth="0.8"
        />
      </svg>
    </div>
  );
}
