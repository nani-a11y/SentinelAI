import * as THREE from "three";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";

export interface HeroSceneHandles {
  scene: THREE.Scene;
  camera: THREE.PerspectiveCamera;
  pivotGroup: THREE.Group;
  shieldGroup: THREE.Group;
  orbitGroup: THREE.Group;
  pedestalGroup: THREE.Group;
  dispose: () => void;
}

function createLimestoneTexture(baseHex: string, grainHex: string, size = 512): THREE.CanvasTexture {
  const canvas = document.createElement("canvas");
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext("2d");
  if (ctx) {
    ctx.fillStyle = baseHex;
    ctx.fillRect(0, 0, size, size);

    // Subtle mineral variation and fine architectural limestone grain
    let seed = 1337;
    const rand = () => {
      seed = (seed * 16807) % 2147483647;
      return (seed - 1) / 2147483646;
    };

    for (let i = 0; i < 4200; i++) {
      const x = rand() * size;
      const y = rand() * size;
      const w = 1 + rand() * 4;
      const h = 1 + rand() * 2;
      ctx.fillStyle = grainHex;
      ctx.globalAlpha = 0.02 + rand() * 0.045;
      ctx.fillRect(x, y, w, h);
    }

    ctx.globalAlpha = 0.03;
    ctx.strokeStyle = grainHex;
    ctx.lineWidth = 1;
    for (let i = 0; i < 18; i++) {
      const y = rand() * size;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.bezierCurveTo(size * 0.33, y + (rand() - 0.5) * 14, size * 0.66, y + (rand() - 0.5) * 14, size, y);
      ctx.stroke();
    }
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.wrapS = THREE.RepeatWrapping;
  texture.wrapT = THREE.RepeatWrapping;
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

function createBrushedMetalTexture(baseValue = 216, contrast = 24, size = 512): THREE.CanvasTexture {
  const canvas = document.createElement("canvas");
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext("2d");
  if (ctx) {
    ctx.fillStyle = `rgb(${baseValue},${baseValue},${baseValue})`;
    ctx.fillRect(0, 0, size, size);

    let seed = 4242;
    const rand = () => {
      seed = (seed * 16807) % 2147483647;
      return (seed - 1) / 2147483646;
    };

    for (let y = 0; y < size; y += 1) {
      const delta = Math.round((rand() - 0.5) * contrast);
      const v = Math.max(0, Math.min(255, baseValue + delta));
      ctx.fillStyle = `rgba(${v},${v},${v},0.35)`;
      ctx.fillRect(0, y, size, 1);
    }
  }
  const texture = new THREE.CanvasTexture(canvas);
  texture.wrapS = THREE.RepeatWrapping;
  texture.wrapT = THREE.RepeatWrapping;
  return texture;
}

/**
 * Builds the canonical SentinelAI heraldic shield silhouette matching the brand SVG.
 */
function createShieldShape(scale = 1): THREE.Shape {
  const s = new THREE.Shape();
  const w = 1.05 * scale;
  const topY = 1.24 * scale;
  const shoulderY = 0.88 * scale;
  const waistY = -0.14 * scale;
  const bottomY = -1.32 * scale;

  s.moveTo(0, topY);
  s.lineTo(w * 0.96, shoulderY);
  s.quadraticCurveTo(w, shoulderY - 0.08 * scale, w * 0.97, waistY);
  s.bezierCurveTo(w * 0.9, -0.78 * scale, w * 0.45, -1.14 * scale, 0, bottomY);
  s.bezierCurveTo(-w * 0.45, -1.14 * scale, -w * 0.9, -0.78 * scale, -w * 0.97, waistY);
  s.quadraticCurveTo(-w, shoulderY - 0.08 * scale, -w * 0.96, shoulderY);
  s.closePath();
  return s;
}

function isPointInsideInnerShield(x: number, y: number): boolean {
  const maxHalfW = 0.84;
  if (y > 0.92 || y < -1.04) return false;
  if (y > 0.68) {
    // Taper along top shoulder chevron
    const t = (y - 0.68) / (0.98 - 0.68);
    return Math.abs(x) <= maxHalfW * (1 - t * 0.85);
  }
  if (y >= -0.12) {
    return Math.abs(x) <= maxHalfW * 0.95;
  }
  // Taper toward lower apex
  const t = (-0.12 - y) / (-0.12 - -1.08);
  const allowed = maxHalfW * 0.95 * Math.pow(Math.max(0, 1 - t), 0.72);
  return Math.abs(x) <= allowed;
}

function createShieldSculpture(
  brushedTex: THREE.CanvasTexture,
  disposables: Array<{ dispose: () => void }>,
): {
  shieldGroup: THREE.Group;
  orbitGroup: THREE.Group;
} {
  const shieldGroup = new THREE.Group();
  shieldGroup.name = "SentinelShield";

  const frameMaterial = new THREE.MeshPhysicalMaterial({
    color: 0x1b1d22,
    metalness: 0.86,
    roughness: 0.28,
    roughnessMap: brushedTex,
    clearcoat: 0.25,
    clearcoatRoughness: 0.28,
  });

  const innerBackMaterial = new THREE.MeshStandardMaterial({
    color: 0x111216,
    metalness: 0.55,
    roughness: 0.62,
  });

  const brickMaterialA = new THREE.MeshPhysicalMaterial({
    color: 0x262930,
    metalness: 0.72,
    roughness: 0.34,
    clearcoat: 0.15,
  });

  const brickMaterialB = new THREE.MeshPhysicalMaterial({
    color: 0x31353e,
    metalness: 0.78,
    roughness: 0.28,
    clearcoat: 0.2,
  });

  const silverRibbonMaterial = new THREE.MeshPhysicalMaterial({
    color: 0xdce1e8,
    metalness: 0.94,
    roughness: 0.18,
    roughnessMap: brushedTex,
    clearcoat: 0.35,
    clearcoatRoughness: 0.16,
  });

  disposables.push(
    frameMaterial,
    innerBackMaterial,
    brickMaterialA,
    brickMaterialB,
    silverRibbonMaterial,
  );

  // 1. Solid outer shield backing with deep architectural bevel
  const outerShape = createShieldShape(1.0);
  const innerHole = createShieldShape(0.83);

  const outerBackGeom = new THREE.ExtrudeGeometry(outerShape, {
    depth: 0.22,
    bevelEnabled: true,
    bevelThickness: 0.055,
    bevelSize: 0.045,
    bevelSegments: 5,
    curveSegments: 32,
  });
  outerBackGeom.translate(0, 0, -0.14);
  disposables.push(outerBackGeom);

  const outerBackMesh = new THREE.Mesh(outerBackGeom, frameMaterial);
  outerBackMesh.castShadow = true;
  outerBackMesh.receiveShadow = true;
  shieldGroup.add(outerBackMesh);

  // 2. Front metallic bezel ring creating the recessed cavity
  const bezelShape = createShieldShape(1.0);
  bezelShape.holes.push(innerHole);

  const bezelGeom = new THREE.ExtrudeGeometry(bezelShape, {
    depth: 0.13,
    bevelEnabled: true,
    bevelThickness: 0.04,
    bevelSize: 0.032,
    bevelSegments: 5,
    curveSegments: 32,
  });
  bezelGeom.translate(0, 0, 0.08);
  disposables.push(bezelGeom);

  const bezelMesh = new THREE.Mesh(bezelGeom, frameMaterial);
  bezelMesh.castShadow = true;
  bezelMesh.receiveShadow = true;
  shieldGroup.add(bezelMesh);

  // 3. Recessed dark cavity floor
  const cavityGeom = new THREE.ExtrudeGeometry(createShieldShape(0.835), {
    depth: 0.04,
    bevelEnabled: false,
    curveSegments: 24,
  });
  cavityGeom.translate(0, 0, 0.05);
  disposables.push(cavityGeom);

  const cavityMesh = new THREE.Mesh(cavityGeom, innerBackMaterial);
  cavityMesh.receiveShadow = true;
  shieldGroup.add(cavityMesh);

  // 4. Recessed firewall brick matrix inside the shield cavity
  const brickW = 0.26;
  const brickH = 0.125;
  const brickD = 0.065;
  const gapX = 0.028;
  const gapY = 0.028;

  const brickShape = new THREE.Shape();
  const bw = brickW / 2;
  const bh = brickH / 2;
  const r = 0.015;
  brickShape.moveTo(-bw + r, -bh);
  brickShape.lineTo(bw - r, -bh);
  brickShape.quadraticCurveTo(bw, -bh, bw, -bh + r);
  brickShape.lineTo(bw, bh - r);
  brickShape.quadraticCurveTo(bw, bh, bw - r, bh);
  brickShape.lineTo(-bw + r, bh);
  brickShape.quadraticCurveTo(-bw, bh, -bw, bh - r);
  brickShape.lineTo(-bw, -bh + r);
  brickShape.quadraticCurveTo(-bw, -bh, -bw + r, -bh);

  const brickGeom = new THREE.ExtrudeGeometry(brickShape, {
    depth: brickD,
    bevelEnabled: true,
    bevelThickness: 0.012,
    bevelSize: 0.01,
    bevelSegments: 2,
  });
  disposables.push(brickGeom);

  const stepY = brickH + gapY;
  const stepX = brickW + gapX;
  let rowIndex = 0;
  const matricesA: THREE.Matrix4[] = [];
  const matricesB: THREE.Matrix4[] = [];

  for (let y = 0.82; y >= -0.94; y -= stepY) {
    const offset = rowIndex % 2 === 0 ? 0 : stepX * 0.5;
    for (let x = -0.9; x <= 0.9; x += stepX) {
      const bx = x + offset;
      const halfCheck = brickW * 0.46;
      if (
        isPointInsideInnerShield(bx - halfCheck, y) &&
        isPointInsideInnerShield(bx + halfCheck, y) &&
        isPointInsideInnerShield(bx, y + bh * 0.88) &&
        isPointInsideInnerShield(bx, y - bh * 0.88)
      ) {
        const useAlt = (rowIndex + Math.round((bx + 1) * 3)) % 2 === 0;
        const m = new THREE.Matrix4().makeTranslation(bx, y, 0.09);
        if (useAlt) {
          matricesB.push(m);
        } else {
          matricesA.push(m);
        }
      }
    }
    rowIndex += 1;
  }

  if (matricesA.length > 0) {
    const instA = new THREE.InstancedMesh(brickGeom, brickMaterialA, matricesA.length);
    matricesA.forEach((m, i) => instA.setMatrixAt(i, m));
    instA.castShadow = true;
    instA.receiveShadow = true;
    shieldGroup.add(instA);
  }
  if (matricesB.length > 0) {
    const instB = new THREE.InstancedMesh(brickGeom, brickMaterialB, matricesB.length);
    matricesB.forEach((m, i) => instB.setMatrixAt(i, m));
    instB.castShadow = true;
    instB.receiveShadow = true;
    shieldGroup.add(instB);
  }

  // 5. Thick brushed-silver protective orbit ribbon wrapping diagonally around the shield
  const orbitTiltGroup = new THREE.Group();
  orbitTiltGroup.name = "ProtectiveOrbitTilt";
  orbitTiltGroup.rotation.set(0.36, -0.22, -0.44);

  const orbitSpinner = new THREE.Group();
  orbitSpinner.name = "ProtectiveOrbit";
  orbitTiltGroup.add(orbitSpinner);

  const ribbonPoints: THREE.Vector3[] = [];
  const segments = 96;
  const radiusX = 1.56;
  const radiusZ = 1.18;
  for (let i = 0; i < segments; i++) {
    const theta = (i / segments) * Math.PI * 2;
    ribbonPoints.push(
      new THREE.Vector3(Math.cos(theta) * radiusX, 0, Math.sin(theta) * radiusZ),
    );
  }
  const orbitCurve = new THREE.CatmullRomCurve3(ribbonPoints, true);

  // Architectural rectangular-beveled ribbon cross-section
  const hw = 0.055; // radial thickness
  const hh = 0.145; // ribbon band height
  const bev = 0.016;
  const ribbonProfile = new THREE.Shape();
  ribbonProfile.moveTo(-hw + bev, -hh);
  ribbonProfile.lineTo(hw - bev, -hh);
  ribbonProfile.lineTo(hw, -hh + bev);
  ribbonProfile.lineTo(hw, hh - bev);
  ribbonProfile.lineTo(hw - bev, hh);
  ribbonProfile.lineTo(-hw + bev, hh);
  ribbonProfile.lineTo(-hw, hh - bev);
  ribbonProfile.lineTo(-hw, -hh + bev);
  ribbonProfile.closePath();

  const ribbonGeom = new THREE.ExtrudeGeometry(ribbonProfile, {
    steps: 140,
    bevelEnabled: false,
    extrudePath: orbitCurve,
  });
  disposables.push(ribbonGeom);

  const ribbonMesh = new THREE.Mesh(ribbonGeom, silverRibbonMaterial);
  ribbonMesh.castShadow = true;
  ribbonMesh.receiveShadow = true;
  orbitSpinner.add(ribbonMesh);

  // Subtle secondary hairline inner orbit accent for depth
  const innerRingGeom = new THREE.TorusGeometry(1.36, 0.012, 12, 96);
  innerRingGeom.rotateX(Math.PI / 2);
  innerRingGeom.scale(1.12, 1, 0.85);
  disposables.push(innerRingGeom);

  const innerRingMesh = new THREE.Mesh(innerRingGeom, silverRibbonMaterial);
  innerRingMesh.position.y = -0.19;
  innerRingMesh.castShadow = true;
  orbitSpinner.add(innerRingMesh);

  shieldGroup.add(orbitTiltGroup);

  return { shieldGroup, orbitGroup: orbitSpinner };
}

function createArchitecturalGallery(
  limestoneWallTex: THREE.CanvasTexture,
  stoneFloorTex: THREE.CanvasTexture,
  basaltTex: THREE.CanvasTexture,
  disposables: Array<{ dispose: () => void }>,
): {
  galleryGroup: THREE.Group;
  pedestalGroup: THREE.Group;
} {
  const galleryGroup = new THREE.Group();
  galleryGroup.name = "ArchitecturalGallery";

  // Polished warm limestone floor
  stoneFloorTex.repeat.set(6, 6);
  const floorMat = new THREE.MeshPhysicalMaterial({
    color: 0xe6dfd3,
    map: stoneFloorTex,
    roughness: 0.18,
    metalness: 0.04,
    clearcoat: 0.35,
    clearcoatRoughness: 0.12,
  });
  const floorGeom = new THREE.PlaneGeometry(36, 36);
  disposables.push(floorMat, floorGeom);

  const floor = new THREE.Mesh(floorGeom, floorMat);
  floor.rotation.x = -Math.PI / 2;
  floor.position.y = -2.25;
  floor.receiveShadow = true;
  galleryGroup.add(floor);

  // Warm ivory limestone back wall
  limestoneWallTex.repeat.set(4, 2);
  const wallMat = new THREE.MeshStandardMaterial({
    color: 0xf1ece2,
    map: limestoneWallTex,
    roughness: 0.88,
    metalness: 0.01,
  });
  const wallGeom = new THREE.PlaneGeometry(36, 18);
  disposables.push(wallMat, wallGeom);

  const backWall = new THREE.Mesh(wallGeom, wallMat);
  backWall.position.set(0, 3.2, -4.1);
  backWall.receiveShadow = true;
  galleryGroup.add(backWall);

  // Subtle architectural gallery pilasters for depth
  const pilasterGeom = new THREE.BoxGeometry(1.1, 14, 0.55);
  disposables.push(pilasterGeom);
  const pilasterPositions = [-6.4, 6.8];
  for (const px of pilasterPositions) {
    const pilaster = new THREE.Mesh(pilasterGeom, wallMat);
    pilaster.position.set(px, 3.0, -3.85);
    pilaster.castShadow = true;
    pilaster.receiveShadow = true;
    galleryGroup.add(pilaster);
  }

  // Off-camera architectural window-mullion gobo to cast natural window shadows from the left
  const frameBarMat = new THREE.MeshBasicMaterial({
    color: 0x000000,
    colorWrite: false,
    depthWrite: false,
  });
  disposables.push(frameBarMat);

  const windowGobo = new THREE.Group();
  windowGobo.position.set(-5.8, 2.8, 2.1);
  windowGobo.rotation.y = Math.PI * 0.28;

  const mullionH = new THREE.BoxGeometry(0.18, 8, 0.12);
  const mullionV = new THREE.BoxGeometry(6, 0.18, 0.12);
  disposables.push(mullionH, mullionV);

  for (const x of [-1.8, 0.1, 2.0]) {
    const bar = new THREE.Mesh(mullionH, frameBarMat);
    bar.position.x = x;
    bar.castShadow = true;
    windowGobo.add(bar);
  }
  for (const y of [-1.2, 1.1, 3.4]) {
    const bar = new THREE.Mesh(mullionV, frameBarMat);
    bar.position.y = y;
    bar.castShadow = true;
    windowGobo.add(bar);
  }
  galleryGroup.add(windowGobo);

  // Dark architectural basalt stone pedestal directly under the shield
  const pedestalGroup = new THREE.Group();
  pedestalGroup.name = "StonePedestal";

  basaltTex.repeat.set(2, 2);
  const pedestalMat = new THREE.MeshStandardMaterial({
    color: 0x222327,
    map: basaltTex,
    roughness: 0.62,
    metalness: 0.12,
  });
  const plinthCapMat = new THREE.MeshStandardMaterial({
    color: 0x1a1b1f,
    map: basaltTex,
    roughness: 0.44,
    metalness: 0.2,
  });
  disposables.push(pedestalMat, plinthCapMat);

  const baseTierGeom = new RoundedBoxGeometry(2.35, 0.22, 1.55, 2, 0.02);
  const bodyTierGeom = new RoundedBoxGeometry(1.92, 0.72, 1.24, 2, 0.02);
  const capTierGeom = new RoundedBoxGeometry(2.06, 0.08, 1.34, 2, 0.015);
  disposables.push(baseTierGeom, bodyTierGeom, capTierGeom);

  const baseTier = new THREE.Mesh(baseTierGeom, pedestalMat);
  baseTier.position.set(0, -2.14, 0);
  baseTier.castShadow = true;
  baseTier.receiveShadow = true;

  const bodyTier = new THREE.Mesh(bodyTierGeom, pedestalMat);
  bodyTier.position.set(0, -1.67, 0);
  bodyTier.castShadow = true;
  bodyTier.receiveShadow = true;

  const capTier = new THREE.Mesh(capTierGeom, plinthCapMat);
  capTier.position.set(0, -1.27, 0);
  capTier.castShadow = true;
  capTier.receiveShadow = true;

  pedestalGroup.add(baseTier, bodyTier, capTier);
  galleryGroup.add(pedestalGroup);

  return { galleryGroup, pedestalGroup };
}

export function buildHeroShieldScene(renderer: THREE.WebGLRenderer): HeroSceneHandles {
  const disposables: Array<{ dispose: () => void }> = [];

  try {
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0xf2ede4);
    scene.fog = new THREE.Fog(0xf2ede4, 12, 26);

    // Subtle architectural studio reflections without external network assets
    const pmrem = new THREE.PMREMGenerator(renderer);
    const roomEnv = new RoomEnvironment();
    const envTarget = pmrem.fromScene(roomEnv, 0.04);
    scene.environment = envTarget.texture;
    scene.environmentIntensity = 0.72;
    roomEnv.dispose();
    pmrem.dispose();
    disposables.push(envTarget);

    const camera = new THREE.PerspectiveCamera(39, 1, 0.1, 45);
    camera.position.set(0, 0.25, 7.1);
    camera.lookAt(0, -0.22, 0);

    // Natural gallery lighting: warm sunlight from upper-left + cool fill
    const hemiLight = new THREE.HemisphereLight(0xfdfaf3, 0xd4cbbd, 0.85);
    scene.add(hemiLight);

    const sunLight = new THREE.DirectionalLight(0xfff4e0, 2.15);
    sunLight.position.set(-7.5, 6.2, 5.2);
    sunLight.castShadow = true;
    sunLight.shadow.mapSize.set(2048, 2048);
    sunLight.shadow.camera.near = 1;
    sunLight.shadow.camera.far = 22;
    sunLight.shadow.camera.left = -5.5;
    sunLight.shadow.camera.right = 5.5;
    sunLight.shadow.camera.top = 5.5;
    sunLight.shadow.camera.bottom = -4.5;
    sunLight.shadow.bias = -0.0002;
    sunLight.shadow.normalBias = 0.006;
    scene.add(sunLight);

    const fillLight = new THREE.DirectionalLight(0xeaf0f6, 0.55);
    fillLight.position.set(5.5, 2.5, 4.0);
    scene.add(fillLight);

    const rimLight = new THREE.DirectionalLight(0xfff2dc, 0.65);
    rimLight.position.set(2.5, 4.0, -3.5);
    scene.add(rimLight);

    const limestoneWallTex = createLimestoneTexture("#f2ede3", "#c8bfb0");
    const stoneFloorTex = createLimestoneTexture("#e5ded2", "#b7ad9c");
    const basaltTex = createLimestoneTexture("#232428", "#121316");
    const brushedTex = createBrushedMetalTexture(218, 26);
    brushedTex.anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());
    disposables.push(limestoneWallTex, stoneFloorTex, basaltTex, brushedTex);

    const { galleryGroup, pedestalGroup } = createArchitecturalGallery(
      limestoneWallTex,
      stoneFloorTex,
      basaltTex,
      disposables,
    );
    scene.add(galleryGroup);

    const pivotGroup = new THREE.Group();
    pivotGroup.name = "HeroPivot";
    pivotGroup.position.set(0, 0.25, 0);
    scene.add(pivotGroup);

    const { shieldGroup, orbitGroup } = createShieldSculpture(brushedTex, disposables);
    pivotGroup.add(shieldGroup);

    const dispose = () => {
      scene.clear();
      scene.environment = null;
      scene.background = null;
      for (const item of disposables) {
        item.dispose();
      }
    };

    return {
      scene,
      camera,
      pivotGroup,
      shieldGroup,
      orbitGroup,
      pedestalGroup,
      dispose,
    };
  } catch (err) {
    for (const item of disposables) {
      item.dispose();
    }
    throw err;
  }
}
