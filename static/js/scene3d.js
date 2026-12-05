(function () {
  const canvas = document.getElementById("bg3dCanvas");
  if (!canvas || typeof THREE === "undefined") {
    return;
  }

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true, powerPreference: "high-performance" });
  } catch (e) {
    return;
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setSize(window.innerWidth, window.innerHeight);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(45, window.innerWidth / window.innerHeight, 0.1, 150);
  camera.position.set(0, 1.2, 18);

  const rootGroup = new THREE.Group();
  scene.add(rootGroup);

  const planeGeo = new THREE.PlaneGeometry(46, 28, 36, 22);
  const planeBasePos = Float32Array.from(planeGeo.attributes.position.array);
  const planeMat = new THREE.MeshBasicMaterial({
    color: 0x22d3ee,
    wireframe: true,
    transparent: true,
    opacity: 0.12,
  });
  const terrainMesh = new THREE.Mesh(planeGeo, planeMat);
  terrainMesh.rotation.x = -Math.PI * 0.38;
  terrainMesh.position.set(0, -4.5, -6);
  rootGroup.add(terrainMesh);

  const topGridGeo = new THREE.PlaneGeometry(34, 20, 22, 14);
  const topGridMat = new THREE.MeshBasicMaterial({
    color: 0x10b981,
    wireframe: true,
    transparent: true,
    opacity: 0.08,
  });
  const topGrid = new THREE.Mesh(topGridGeo, topGridMat);
  topGrid.rotation.x = Math.PI * 0.34;
  topGrid.position.set(6, 7.5, -10);
  rootGroup.add(topGrid);

  const focalGroup = new THREE.Group();
  focalGroup.position.set(5.4, 0.4, -2);
  rootGroup.add(focalGroup);

  const primaryMat = new THREE.MeshBasicMaterial({
    color: 0x22d3ee,
    wireframe: true,
    transparent: true,
    opacity: 0.34,
  });
  const secondaryMat = new THREE.MeshBasicMaterial({
    color: 0x10b981,
    wireframe: true,
    transparent: true,
    opacity: 0.25,
  });

  const sculptures = {};

  const dashGroup = new THREE.Group();
  dashGroup.add(new THREE.Mesh(new THREE.OctahedronGeometry(3.4, 1), primaryMat));
  const dashRing = new THREE.Mesh(new THREE.TorusGeometry(4.8, 0.08, 8, 48), secondaryMat);
  dashRing.rotation.x = Math.PI * 0.35;
  dashGroup.add(dashRing);
  sculptures.dashboard = dashGroup;

  const audioGroup = new THREE.Group();
  for (let i = 0; i < 4; i++) {
    const r = new THREE.Mesh(
      new THREE.TorusGeometry(1.6 + i * 0.95, 0.06, 8, 56),
      i % 2 === 0 ? primaryMat : secondaryMat
    );
    r.rotation.x = Math.PI * (0.25 + i * 0.12);
    r.rotation.y = i * 0.4;
    audioGroup.add(r);
  }
  sculptures.audio = audioGroup;

  const textGroup = new THREE.Group();
  textGroup.add(new THREE.Mesh(new THREE.BoxGeometry(4.4, 4.4, 4.4, 4, 4, 4), primaryMat));
  textGroup.add(new THREE.Mesh(new THREE.BoxGeometry(2.6, 2.6, 2.6, 2, 2, 2), secondaryMat));
  sculptures.analyzer = textGroup;

  const bulkGroup = new THREE.Group();
  for (let x = -1; x <= 1; x++) {
    for (let z = -1; z <= 1; z++) {
      const h = 1.6 + ((Math.abs(x + z) + 1) * 1.1);
      const col = new THREE.Mesh(new THREE.BoxGeometry(1.0, h, 1.0, 1, 3, 1), (x + z) % 2 === 0 ? primaryMat : secondaryMat);
      col.position.set(x * 1.6, h * 0.15 - 0.5, z * 1.6);
      bulkGroup.add(col);
    }
  }
  sculptures.bulk = bulkGroup;

  const polGroup = new THREE.Group();
  polGroup.add(new THREE.Mesh(new THREE.TorusKnotGeometry(2.5, 0.45, 72, 10, 2, 3), primaryMat));
  polGroup.add(new THREE.Mesh(new THREE.IcosahedronGeometry(4.3, 0), secondaryMat));
  sculptures.policies = polGroup;

  const histGroup = new THREE.Group();
  for (let i = 0; i < 5; i++) {
    const layer = new THREE.Mesh(new THREE.BoxGeometry(4.6, 0.16, 3.2, 4, 1, 3), i % 2 === 0 ? primaryMat : secondaryMat);
    layer.position.y = (i - 2) * 1.1;
    layer.rotation.y = i * 0.15;
    histGroup.add(layer);
  }
  sculptures.history = histGroup;

  const simGroup = new THREE.Group();
  const simParticlesGeo = new THREE.BufferGeometry();
  const simCount = 900;
  const simPositions = new Float32Array(simCount * 3);
  for (let i = 0; i < simCount; i++) {
    const a = (i / simCount) * Math.PI * 2 * 6;
    const rad = 2.6 + Math.sin(i * 0.37) * 1.6;
    simPositions[i * 3] = Math.cos(a) * rad;
    simPositions[i * 3 + 1] = ((i / simCount) - 0.5) * 6.0;
    simPositions[i * 3 + 2] = Math.sin(a) * rad;
  }
  simParticlesGeo.setAttribute("position", new THREE.BufferAttribute(simPositions, 3));
  const simPts = new THREE.Points(
    simParticlesGeo,
    new THREE.PointsMaterial({ color: 0x22d3ee, size: 0.1, transparent: true, opacity: 0.75 })
  );
  simGroup.add(simPts);
  simGroup.add(new THREE.Mesh(new THREE.TorusGeometry(3.5, 0.05, 6, 48), secondaryMat));
  sculptures.simulation = simGroup;

  const perfGroup = new THREE.Group();
  perfGroup.add(new THREE.Mesh(new THREE.DodecahedronGeometry(3.1, 0), primaryMat));
  perfGroup.add(new THREE.Mesh(new THREE.IcosahedronGeometry(4.2, 0), secondaryMat));
  sculptures.performance = perfGroup;

  const legalGroup = new THREE.Group();
  legalGroup.add(new THREE.Mesh(new THREE.CylinderGeometry(2.8, 2.8, 4.2, 6, 3, true), primaryMat));
  sculptures.privacy = legalGroup;
  sculptures.terms = legalGroup;
  sculptures.security = legalGroup;

  Object.values(sculptures).forEach((grp) => {
    if (!focalGroup.children.includes(grp)) {
      grp.visible = false;
      focalGroup.add(grp);
    }
  });

  let activeView = "dashboard";
  let targetMouseX = 0;
  let targetMouseY = 0;
  let smoothMouseX = 0;
  let smoothMouseY = 0;
  let scrollProgress = 0;

  function setActiveView(viewName) {
    activeView = viewName || "dashboard";
    Object.keys(sculptures).forEach((k) => {
      sculptures[k].visible = k === activeView;
    });
    if (!sculptures[activeView]) {
      sculptures.dashboard.visible = true;
    }
  }

  function applyTheme(theme) {
    const isLight = theme === "light";
    planeMat.color.setHex(isLight ? 0x0284c7 : 0x22d3ee);
    planeMat.opacity = isLight ? 0.14 : 0.12;
    topGridMat.color.setHex(isLight ? 0x059669 : 0x10b981);
    topGridMat.opacity = isLight ? 0.11 : 0.08;
    primaryMat.color.setHex(isLight ? 0x0f172a : 0x22d3ee);
    primaryMat.opacity = isLight ? 0.22 : 0.34;
    secondaryMat.color.setHex(isLight ? 0x0284c7 : 0x10b981);
    secondaryMat.opacity = isLight ? 0.22 : 0.25;
  }

  window.SafeVoice3D = {
    setView: setActiveView,
    setTheme: applyTheme,
  };

  setActiveView("dashboard");
  applyTheme(document.documentElement.getAttribute("data-theme") || "dark");

  window.addEventListener("pointermove", (e) => {
    targetMouseX = (e.clientX / window.innerWidth) * 2 - 1;
    targetMouseY = -(e.clientY / window.innerHeight) * 2 + 1;
  }, { passive: true });

  function updateScroll() {
    const doc = document.documentElement;
    const maxScroll = Math.max(1, doc.scrollHeight - window.innerHeight);
    scrollProgress = Math.min(1, Math.max(0, window.scrollY / maxScroll));
  }
  window.addEventListener("scroll", updateScroll, { passive: true });
  updateScroll();

  window.addEventListener("resize", () => {
    camera.aspect = window.innerWidth / window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth, window.innerHeight);
    const isMobile = window.innerWidth < 768;
    focalGroup.position.x = isMobile ? 0 : 5.4;
    focalGroup.scale.setScalar(isMobile ? 0.72 : 1.0);
  });

  if (window.innerWidth < 768) {
    focalGroup.position.x = 0;
    focalGroup.scale.setScalar(0.72);
  }

  const clock = new THREE.Clock();
  function animate() {
    requestAnimationFrame(animate);
    const t = clock.getElapsedTime();

    smoothMouseX += (targetMouseX - smoothMouseX) * 0.06;
    smoothMouseY += (targetMouseY - smoothMouseY) * 0.06;

    const pos = planeGeo.attributes.position.array;
    for (let i = 0; i < pos.length; i += 3) {
      const bx = planeBasePos[i];
      const by = planeBasePos[i + 1];
      pos[i + 2] =
        Math.sin(bx * 0.26 + t * 0.8 + scrollProgress * 4.0) * 0.85 +
        Math.cos(by * 0.3 + t * 0.6 + smoothMouseX * 1.5) * 0.65;
    }
    planeGeo.attributes.position.needsUpdate = true;

    topGrid.position.y = 7.5 - scrollProgress * 5.0 + smoothMouseY * 0.8;
    topGrid.rotation.z = t * 0.04 + smoothMouseX * 0.15;

    focalGroup.rotation.y = t * 0.25 + smoothMouseX * 0.65 + scrollProgress * Math.PI;
    focalGroup.rotation.x = Math.sin(t * 0.2) * 0.15 + smoothMouseY * 0.45 + scrollProgress * 0.6;
    focalGroup.position.y = 0.6 - scrollProgress * 2.8 + smoothMouseY * 0.6;

    camera.position.x = smoothMouseX * 1.1;
    camera.position.y = 1.2 + smoothMouseY * 0.7 - scrollProgress * 1.2;
    camera.lookAt(0, -scrollProgress * 1.4, -2);

    renderer.render(scene, camera);
  }
  animate();
})();
