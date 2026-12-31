import { useEffect, useRef, useState, type RefObject } from "react";
import * as THREE from "three";
import gsap from "gsap";
import { buildHeroShieldScene, type HeroSceneHandles } from "./HeroShieldScene";

const MAX_TILT_Y = THREE.MathUtils.degToRad(10.5);
const MAX_TILT_X = THREE.MathUtils.degToRad(8.5);
const DAMPING_SPEED = 5.2;

export interface HeroShieldState {
  webglSupported: boolean;
  contextLost: boolean;
  reducedMotion: boolean;
}

export function useHeroShieldController(
  canvasRef: RefObject<HTMLCanvasElement | null>,
  stageRef: RefObject<HTMLElement | null>,
): HeroShieldState {
  const [webglSupported, setWebglSupported] = useState(true);
  const [contextLost, setContextLost] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? Boolean(window.matchMedia("(prefers-reduced-motion: reduce)")?.matches)
      : false,
  );
  const reducedMotionRef = useRef(reducedMotion);
  reducedMotionRef.current = reducedMotion;

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    setReducedMotion(Boolean(mq.matches));
    mq.addEventListener?.("change", onChange);
    return () => mq.removeEventListener?.("change", onChange);
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    const stage = stageRef.current;
    if (!canvas || !stage) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        canvas,
        antialias: true,
        alpha: false,
        powerPreference: "high-performance",
      });
    } catch {
      setWebglSupported(false);
      return;
    }

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 0.98;
    renderer.outputColorSpace = THREE.SRGBColorSpace;

    let handles: HeroSceneHandles;
    try {
      handles = buildHeroShieldScene(renderer);
    } catch {
      renderer.dispose();
      setWebglSupported(false);
      return;
    }

    const targetTilt = { x: 0, y: 0 };
    const currentTilt = { x: 0, y: 0 };
    let isContextLost = false;
    let isPageVisible = typeof document === "undefined" ? true : !document.hidden;
    let isStageVisible = true;
    let rafId = 0;
    let lastTime = performance.now();
    let elapsed = 0;

    const renderStaticFrame = () => {
      if (isContextLost) return;
      renderer.render(handles.scene, handles.camera);
    };

    const updateSize = () => {
      const rect = stage.getBoundingClientRect();
      const width = Math.max(1, Math.round(rect.width));
      const height = Math.max(1, Math.round(rect.height));
      const aspect = width / height;
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setSize(width, height, false);
      handles.camera.aspect = aspect;
      const isCompact = width <= 640;
      handles.camera.position.z = isCompact ? 7.9 : aspect < 1 ? 7.1 + (1 - aspect) * 1.4 : 7.1;
      handles.camera.lookAt(0, isCompact ? -0.34 : -0.22, 0);
      handles.camera.updateProjectionMatrix();
      renderStaticFrame();
    };

    updateSize();

    const resizeObserver =
      typeof ResizeObserver !== "undefined" ? new ResizeObserver(updateSize) : null;
    resizeObserver?.observe(stage);

    const stopLoop = () => {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    const startLoop = () => {
      if (rafId || isContextLost || reducedMotionRef.current || !isPageVisible || !isStageVisible) {
        return;
      }
      lastTime = performance.now();
      rafId = window.requestAnimationFrame(renderFrame);
    };

    const handlePointerMove = (event: PointerEvent) => {
      if (reducedMotionRef.current || isContextLost) return;
      const rect = stage.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const nx = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      const ny = ((event.clientY - rect.top) / rect.height) * 2 - 1;
      targetTilt.y = THREE.MathUtils.clamp(nx, -1, 1) * MAX_TILT_Y;
      targetTilt.x = THREE.MathUtils.clamp(ny, -1, 1) * MAX_TILT_X;
    };

    const handlePointerLeave = () => {
      targetTilt.x = 0;
      targetTilt.y = 0;
    };

    const handleContextLost = (event: Event) => {
      event.preventDefault();
      isContextLost = true;
      stopLoop();
      setContextLost(true);
    };

    const handleContextRestored = () => {
      isContextLost = false;
      setContextLost(false);
      renderStaticFrame();
      startLoop();
    };

    const handleVisibilityChange = () => {
      isPageVisible = !document.hidden;
      if (isPageVisible) {
        startLoop();
      } else {
        stopLoop();
      }
    };

    const intersectionObserver =
      typeof IntersectionObserver !== "undefined"
        ? new IntersectionObserver(
            (entries) => {
              const entry = entries[0];
              if (!entry) return;
              isStageVisible = entry.isIntersecting;
              if (isStageVisible) {
                startLoop();
              } else {
                stopLoop();
              }
            },
            { threshold: 0.05 },
          )
        : null;
    intersectionObserver?.observe(stage);

    stage.addEventListener("pointermove", handlePointerMove);
    stage.addEventListener("pointerleave", handlePointerLeave);
    canvas.addEventListener("webglcontextlost", handleContextLost);
    canvas.addEventListener("webglcontextrestored", handleContextRestored);
    document.addEventListener("visibilitychange", handleVisibilityChange);

    const gsapCtx = gsap.context(() => {
      if (!reducedMotionRef.current) {
        gsap.fromTo(
          handles.pivotGroup.position,
          { y: 0.14 },
          { y: 0.25, duration: 1.15, ease: "power3.out" },
        );
        gsap.fromTo(
          handles.pivotGroup.scale,
          { x: 0.92, y: 0.92, z: 0.92 },
          { x: 1, y: 1, z: 1, duration: 1.1, ease: "power3.out" },
        );
        gsap.fromTo(
          handles.shieldGroup.rotation,
          { y: -0.32 },
          { y: 0, duration: 1.25, ease: "power3.out" },
        );
      }
    });

    function renderFrame(now: number) {
      rafId = 0;
      if (isContextLost || !isPageVisible || !isStageVisible) return;

      const dt = Math.min(0.05, Math.max(0.001, (now - lastTime) / 1000));
      lastTime = now;

      if (!reducedMotionRef.current) {
        elapsed += dt;
        const alpha = 1 - Math.exp(-DAMPING_SPEED * dt);
        currentTilt.x += (targetTilt.x - currentTilt.x) * alpha;
        currentTilt.y += (targetTilt.y - currentTilt.y) * alpha;

        handles.pivotGroup.rotation.x = currentTilt.x;
        handles.pivotGroup.rotation.y = currentTilt.y;

        // Subtle floating motion + slow independent protective orbit rotation
        handles.shieldGroup.position.y = Math.sin(elapsed * 1.15) * 0.055;
        handles.orbitGroup.rotation.y += dt * 0.22;
      } else {
        handles.pivotGroup.rotation.set(0, 0, 0);
        handles.shieldGroup.position.y = 0;
      }

      renderer.render(handles.scene, handles.camera);
      if (!reducedMotionRef.current) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    }

    renderStaticFrame();
    startLoop();

    return () => {
      stopLoop();
      gsapCtx.revert();
      resizeObserver?.disconnect();
      intersectionObserver?.disconnect();
      stage.removeEventListener("pointermove", handlePointerMove);
      stage.removeEventListener("pointerleave", handlePointerLeave);
      canvas.removeEventListener("webglcontextlost", handleContextLost);
      canvas.removeEventListener("webglcontextrestored", handleContextRestored);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      handles.dispose();
      renderer.dispose();
    };
  }, [canvasRef, stageRef]);

  return { webglSupported, contextLost, reducedMotion };
}
