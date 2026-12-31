import { useRef } from "react";
import { useHeroShieldController } from "../hero/useHeroShieldController";
import { HeroFallbackEmblem } from "./HeroFallbackEmblem";

export function HeroGatewayCanvas() {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const { webglSupported, contextLost } = useHeroShieldController(canvasRef, stageRef);

  const showFallback = !webglSupported || contextLost;

  return (
    <div ref={stageRef} className="hero-stage" data-testid="hero-3d-stage">
      <canvas
        ref={canvasRef}
        className={`hero-canvas${showFallback ? " hero-canvas-hidden" : ""}`}
        aria-label="Interactive 3D SentinelAI shield sculpture with brushed silver protective orbit on a dark stone pedestal"
        role="img"
      />
      {showFallback && <HeroFallbackEmblem />}
    </div>
  );
}

export default HeroGatewayCanvas;
