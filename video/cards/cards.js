// Motion for the drawn scenes. Every cue is the moment the narration says a word:
// at("s03", "patches") is that word's start, in film time (see words.json).
const norm = (w) => w.toLowerCase().replace(/[^a-z0-9]/g, "");
const at = (seg, word, nth = 0) => {
  const hit = WORDS[seg].filter((w) => norm(w[0]) === word)[nth];
  if (!hit) throw new Error(`no word "${word}" #${nth} in ${seg}`);
  return SEG[seg].start + hit[1];
};
const land = (sel, t, from = {}, dur = 0.6) =>
  tl.fromTo(sel, { opacity: 0, ...from }, { opacity: 1, x: 0, y: 0, scale: 1, filter: "blur(0px)", duration: dur, ease: "expo.out" }, t);
const draw = (sel, t, dur = 0.45) => tl.to(sel, { strokeDashoffset: 0, duration: dur, ease: "power2.inOut" }, t);
const hide = (sel) => gsap.set(sel, { opacity: 0 });
// A scene arrives sharpening and leaves blurring, so consecutive scenes swap on one ground.
const scene = (id, enter = true) => {
  const { start, end } = SLOT[id];
  if (enter) tl.fromTo(`#${id} .stage`, { opacity: 0, filter: "blur(12px)" }, { opacity: 1, filter: "blur(0px)", duration: 0.22, ease: "power2.out" }, start);
  tl.to(`#${id} .stage`, { opacity: 0, filter: "blur(12px)", duration: 0.2, ease: "power2.in" }, end - 0.21);
};

// ---- 1. why: an agent, its tools, and the message that gets one of them run -------------------
{
  scene("card-why", false); // on screen from the first frame: it is the thumbnail
  gsap.set("#why-t1, #why-t2, #why-t3", { opacity: 0.28 }); // ghosts: the opening frame already shows what the scene is about
  hide("#why-line, #why-msg, #why-right, #why-t2b, #why-ran, #why-stamp, #why-dot");
  gsap.set("#why-strike", { scaleX: 0, transformOrigin: "left center" });
  tl.to("#why-agent", { scale: 1.07, duration: 0.25, ease: "power3.out" }, at("s01", "agents")).to("#why-agent", { scale: 1, duration: 0.5, ease: "power2.out" }, at("s01", "agents") + 0.25);
  [["read", 1], ["move", 2], ["send", 3]].forEach(([word, n]) => {
    const t = at("s01", word);
    draw(`#why-w${n}`, at("s01", "hold") + n * 0.1, 0.45);
    tl.to(`#why-t${n}`, { opacity: 1, scale: 1.05, duration: 0.25, ease: "power3.out" }, t).to(`#why-t${n}`, { scale: 1, duration: 0.4, ease: "power2.out" }, t + 0.25);
  });
  land("#why-line", at("s01", "usual") - 0.1, { filter: "blur(8px)" }, 0.3);
  tl.to("#why-strike", { scaleX: 1, duration: 0.28, ease: "power3.out" }, at("s01", "not"));
  const talked = at("s01", "talked");
  land("#why-msg", talked - 0.15, { x: -90 }, 0.6);
  draw("#why-w0", talked + 0.2, 0.3);
  // The instruction travels: message, agent, then down the wire to the tool.
  tl.set("#why-dot", { x: 600, y: 580, opacity: 1 }, talked + 0.3);
  tl.to("#why-dot", { x: 720, duration: 0.3, ease: "power1.in" }, talked + 0.3);
  tl.to("#why-agent", { borderColor: "#FFB347", outlineColor: "rgba(255,179,71,0.16)", duration: 0.2 }, talked + 0.6);
  const call = at("s01", "tool");
  tl.set("#why-dot", { x: 980, y: 580, backgroundColor: "#FF5C5C" }, call);
  tl.to("#why-dot", { x: 1190, duration: 0.34, ease: "power2.in" }, call);
  draw("#why-hot", call, 0.34);
  tl.to("#why-dot", { opacity: 0, duration: 0.1 }, call + 0.34);
  tl.to("#why-t2", { borderColor: "#FF5C5C", backgroundColor: "#2A151A", duration: 0.18 }, call + 0.34);
  tl.to("#why-t2a", { opacity: 0, duration: 0.12 }, call + 0.34);
  land("#why-t2b", call + 0.42, {}, 0.25);
  land("#why-ran", call + 0.5, { scale: 0.6 }, 0.35);
  tl.to("#why-wrong", { opacity: 0, filter: "blur(8px)", duration: 0.18, ease: "power2.in" }, call - 0.25);
  land("#why-right", call - 0.1, { filter: "blur(8px)" }, 0.25);
  tl.fromTo("#why-stamp", { opacity: 0, scale: 1.7, rotation: -3 }, { opacity: 1, scale: 1, rotation: -3, duration: 0.3, ease: "power4.out" }, at("s01", "should"));
}

// ---- 2. the gap: find, fix by hand, then two things nobody checked -----------------------------
{
  scene("card-gap");
  const s = SEG.s02.start;
  hide("#gap-c1, #gap-c2, #gap-c3, #gap-c4, #gap-hopelabel, #gap-looplabel");
  gsap.set("#gap-typed, #gap-typed2", { scaleX: 0, transformOrigin: "left center" });
  gsap.set("#gap-c1 .row.bad", { opacity: 0.25 });
  land("#gap-c1", s + 0.1, { y: 60, scale: 0.94 }, 0.7);
  tl.to("#gap-c1 .row.bad", { opacity: 1, duration: 0.2, stagger: 0.12 }, at("s02", "failures"));
  const person = at("s02", "person");
  draw("#gap-a1", person - 0.15, 0.25);
  land("#gap-c2", person, { y: 60, scale: 0.94 }, 0.7);
  tl.to("#gap-typed", { scaleX: 1, duration: 0.5, ease: "none" }, at("s02", "rewrites"));
  tl.to("#gap-typed2", { scaleX: 1, duration: 0.35, ease: "none" }, at("s02", "rewrites") + 0.5);
  const hopes = at("s02", "hopes");
  draw("#gap-a2", hopes - 0.15, 0.25);
  land("#gap-c3", hopes, { y: 60, scale: 0.94 }, 0.7);
  draw("#gap-hope", hopes + 0.15, 0.4); // over card 3 first, then on to card 4
  land("#gap-hopelabel", hopes + 0.2, { filter: "blur(6px)" }, 0.3);
  tl.from("#gap-c3 .row", { opacity: 0, duration: 0.2, stagger: 0.06 }, at("s02", "fix"));
  const broke = at("s02", "did");
  draw("#gap-a3", broke - 0.15, 0.25);
  draw("#gap-hope2", broke, 0.4);
  land("#gap-c4", broke, { y: 60, scale: 0.94 }, 0.7);
  tl.from("#gap-c4 .row", { opacity: 0, duration: 0.2, stagger: 0.06 }, at("s02", "not"));
  tl.to("#gap-loop", { opacity: 1, duration: 0.3 }, at("s02", "break"));
  land("#gap-looplabel", at("s02", "break") + 0.1, { filter: "blur(6px)" }, 0.3);
}

// ---- 3. the pitch: the loop, drawn around the agent you just changed --------------------------
{
  scene("card-pitch");
  const s = SEG.s03.start;
  hide("#pitch-ch1, #pitch-ch2, #pitch-ch3, #pitch-mark, #pitch-s1, #pitch-s2, #pitch-s3, #pitch-gate, #pitch-keep, #pitch-hold, .pitch-probe");
  tl.fromTo("#pitch-agent", { x: 550, opacity: 0, scale: 0.94 }, { x: 550, opacity: 1, scale: 1, duration: 0.7, ease: "expo.out" }, s + 0.1);
  tl.to("#pitch-agent", { x: 0, duration: 0.55, ease: "power3.inOut" }, at("s03", "patch") - 0.25); // makes room for the loop
  [["prompt", 1], ["tool", 2], ["model", 3]].forEach(([word, n]) => land(`#pitch-ch${n}`, at("s03", word), { scale: 0.5 }, 0.4));
  const name = at("s03", "patch");
  tl.to("#pitch-q", { opacity: 0, filter: "blur(10px)", duration: 0.18, ease: "power2.in" }, name - 0.2);
  land("#pitch-mark", name, { filter: "blur(10px)" }, 0.3);
  const attack = at("s03", "attacks");
  land("#pitch-s1", attack - 0.1, { y: -50 }, 0.6);
  // Probes leave the attack station and hit the agent box.
  gsap.utils.toArray(".pitch-probe").forEach((dot, i) => {
    const t = attack + 0.25 + i * 0.11;
    tl.set(dot, { x: 770, y: 360 + i * 6, opacity: 1 }, t);
    tl.to(dot, { x: 686, y: 400 + i * 78, duration: 0.3, ease: "power2.in" }, t);
    tl.to(dot, { opacity: 0, scale: 2.2, duration: 0.16 }, t + 0.3);
  });
  const patch = at("s03", "patches");
  draw("#pitch-a1", patch - 0.2, 0.25);
  land("#pitch-s2", patch - 0.1, { y: -50 }, 0.6);
  draw("#pitch-shield", patch + 0.1, 0.7);
  const keeps = at("s03", "keeps");
  draw("#pitch-a2", keeps - 0.2, 0.25);
  land("#pitch-s3", keeps - 0.1, { y: -50 }, 0.6);
  draw("#pitch-a3", keeps + 0.3, 0.25);
  land("#pitch-gate", keeps + 0.4, { y: -30 }, 0.5);
  draw("#pitch-k1", at("s03", "drop"), 0.25);
  draw("#pitch-k2", at("s03", "lost"), 0.25);
  land("#pitch-keep", at("s03", "lost") + 0.25, { scale: 0.6 }, 0.35);
  const then = at("s03", "then");
  land("#pitch-hold", then, { y: 70, scale: 0.96 }, 0.7);
  tl.to("#pitch-hold .dots i", { borderColor: "#4DA3FF", backgroundColor: "rgba(77,163,255,0.25)", duration: 0.12, stagger: 0.09 }, at("s03", "scores"));
}

// ---- 4. the build: one diagram, each part lit as it is named ------------------------------------
{
  scene("card-arch");
  const s = SEG.s13.start;
  hide("#arch-fall, #arch-r1, #arch-r2, #arch-m2, #arch-ok2, #arch-rec, #arch-cost, #arch-usd");
  // One part per beat: each block and the wire into it arrive when the narration names it.
  const part = (n, word, color, wire) => {
    const t = at("s13", word);
    gsap.set(`#arch-n${n}`, { borderColor: color });
    land(`#arch-n${n}`, t - 0.1, { y: 30, scale: 0.94 }, 0.55);
    if (wire) draw(`#arch-${wire}`, t - 0.15, 0.3);
  };
  part(1, "typed", "#8B98A9");
  part(2, "sandboxed", "#8B98A9", "a1");
  part(3, "judge", "#5BE3A4", "a2");
  part(4, "and", "#4DA3FF", "a3");
  part(5, "verifier", "#4DA3FF", "a4");
  part(6, "attacker", "#FF5C5C", "a5");
  const attacker = at("s13", "attacker");
  draw("#arch-a6", attacker + 0.2, 0.25);
  land("#arch-fall", attacker + 0.3, { x: -50 }, 0.5);
  land("#arch-r1", at("s13", "declined"), { scale: 0.5 }, 0.3);
  land("#arch-r2", at("s13", "twice"), { scale: 0.5 }, 0.3);
  land("#arch-m2", at("s13", "fell"), { y: -24 }, 0.45);
  land("#arch-ok2", at("s13", "fell") + 0.25, { scale: 0.5 }, 0.3); // the fallback answered on both splits
  land("#arch-rec", at("s13", "recorded"), { filter: "blur(6px)" }, 0.3);
  const cost = at("s13", "cost");
  land("#arch-cost", cost - 0.2, { x: 60 }, 0.5);
  // The figure is the stored run's cost, shown whole: no count-up through values no run produced.
  document.querySelector("#arch-usd").textContent = "$" + COST_USD.toFixed(2);
  land("#arch-usd", at("s13", "18") - 0.05, { scale: 0.7 }, 0.35);
  tl.fromTo("#arch-fill", { scaleX: 0, transformOrigin: "left center" }, { scaleX: 1, duration: 0.6, ease: "power2.out" }, at("s13", "18"));
}

// ---- 5. close ------------------------------------------------------------------------------------
{
  const s = SEG.s14.start;
  tl.fromTo("#card-close .stage", { opacity: 0 }, { opacity: 1, duration: 0.2 }, SLOT["card-close"].start);
  hide("#close-url");
  [["attack", 1], ["patch", 2], ["prove", 3]].forEach(([word, n]) =>
    tl.fromTo(`#close-${n}`, { opacity: 0, filter: "blur(10px)" }, { opacity: 1, filter: "blur(0px)", duration: 0.22, ease: "power2.out" }, at("s14", word)));
  land("#close-url", at("s14", "held") + 0.2, {}, 0.4);
}
