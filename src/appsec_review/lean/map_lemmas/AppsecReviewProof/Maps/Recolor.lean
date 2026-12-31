import AppsecReviewProof.Maps.Rotate
/-! The colours after an insertion. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)
open Rules

/-! ### The loop in a form without shared continuations -/

def isRed (w : Ptr) (s : Site) : M Bool :=
  if w.isNull then pure false else StdTree.color w s >>= fun c => pure (c == StdTree.red)

/-- What the loop does at `x` below the red `p`, which is on side `d` of `g`. -/
def fixRed (hdr : Ptr) (s : Site) (next : Ptr → M Unit) (x p g : Ptr) (d : Side) : M Unit :=
  StdTree.child d.other g s >>= fun w => isRed w s >>= fun both =>
    if both then
      StdTree.setColor p StdTree.black s >>= fun _ => StdTree.setColor w StdTree.black s >>= fun _ =>
        StdTree.setColor g StdTree.red s >>= fun _ => next g
    else
      StdTree.child d.other p s >>= fun k => ptrEq x k s >>= fun inner =>
        (if inner then StdTree.rotate d p hdr s else pure ()) >>= fun _ =>
          StdTree.parent (if inner then p else x) s >>= fun q => StdTree.setColor q StdTree.black s >>= fun _ =>
            StdTree.setColor g StdTree.red s >>= fun _ => StdTree.rotate d.other g hdr s >>= fun _ =>
              next (if inner then p else x)

def fixStep (hdr : Ptr) (s : Site) (next : Ptr → M Unit) (x : Ptr) : M Unit :=
  StdTree.parent hdr s >>= fun r => ptrEq x r s >>= fun e =>
    if e then pure ()
    else StdTree.parent x s >>= fun p => StdTree.color p s >>= fun c =>
      if c != StdTree.red then pure ()
      else StdTree.parent p s >>= fun g => StdTree.child .left g s >>= fun l => ptrEq p l s >>= fun e =>
        fixRed hdr s next x p g (if e then .left else .right)

theorem bind_congr2 {α β : Type} {x y : M α} {f g : α → M β} (h : x = y) (h2 : ∀ a, f a = g a) : (x >>= f) = (y >>= g) := by
  rw [h, funext h2]

theorem bind_assoc3 {α β γ : Type} (x : M α) (f : α → M β) (g : β → M γ) :
    ((x >>= f) >>= g) = (x >>= fun a => f a >>= g) := by
  funext m
  simp only [M.bind_apply]
  cases x m <;> rfl

theorem pure_congr {α β : Type} {a : α} {f g : α → M β} (h : f a = g a) : (pure a >>= f) = (pure a >>= g) := h

theorem loop_congr {α β : Type} {f g : (α → M β) → α → M β} (h : ∀ next x, f next x = g next x) (n : Nat) (x : α) :
    M.loop f n x = M.loop g n x := by
  rw [funext fun next => funext (h next)]

theorem recolor_eq (x hdr : Ptr) (s : Site) : StdTree.recolor x hdr s = (StdTree.nodes >>= fun n =>
    M.loop (fixStep hdr s) n x >>= fun _ => StdTree.parent hdr s >>= fun r => StdTree.setColor r StdTree.black s) := by
  unfold StdTree.recolor
  refine bind_congr fun n => bind_congr2 (loop_congr (fun next x => ?_) n x) fun _ => rfl
  unfold fixStep
  refine bind_congr fun r => bind_congr fun e => ?_
  cases e
  · refine bind_congr fun p => bind_congr fun c => ?_
    cases c != StdTree.red
    · refine bind_congr fun g => bind_congr fun l => bind_congr fun e => ?_
      unfold fixRed isRed
      refine bind_congr fun w => ?_
      try dsimp only
      cases w.isNull
      · simp only [Bool.false_eq_true, ite_false]
        refine Eq.trans ?_ (bind_assoc3 _ _ _).symm
        refine bind_congr fun c => pure_congr ?_
        cases c == StdTree.red
        · refine bind_congr fun k => bind_congr fun inner => ?_
          cases inner <;> rfl
        · rfl
      · simp only [ite_true]
        refine pure_congr (bind_congr fun k => bind_congr fun inner => ?_)
        cases inner <;> rfl
    · rfl
  · rfl

/-! ### Which cells are not the same -/

/-- None of the nodes is at `x`. -/
def Far (zs : List Nat) (x : Ptr) : Prop := ∀ z ∈ zs, start z ≠ x

section
variable {hdr : Ptr} {cs : List Ptr} {all pre post ns zs : List Nat} {V W : Ptr → Cell} {up u x y z : Ptr} {b h k : Nat}
  {c pd : Bool}

theorem Far.at (e : x = start b) (h : ∀ z ∈ zs, z ≠ b) : Far zs x := fun z hz e' => h z hz (start_inj (e'.trans e))

theorem T.far (t : T V up x ns k c) (h : ∀ z ∈ zs, z ∉ ns) : Far zs x := fun z hz => t.root_ne (h z hz)

theorem Env.far (E : Env hdr cs all) : Far zs hdr := fun z _ e => E.own z e.symm

theorem Ctx.far (t : Ctx V hdr u x pre post h pd) (E : Env hdr cs all) (h : ∀ z ∈ zs, z ∉ pre ++ post) : Far zs u := by
  rcases t.up_mem with e | ⟨b, hb, e⟩
  · rw [e]
    exact E.far
  · exact .at e fun z hz e' => h z hz (e' ▸ hb)

theorem T.root_off (t : T V up x ns k c) (h : Far ns z) (h0 : z ≠ .null) : x ≠ z := by
  rcases t.root with e | ⟨b, hb, e⟩
  · rw [e]
    exact h0.symm
  · rw [e]
    exact h b hb

theorem T.within (t : T V up x ns k c) (h : ∀ b ∈ ns, start b ∈ cs) : x = .null ∨ x ∈ cs :=
  t.root.imp id fun ⟨b, hb, e⟩ => e ▸ h b hb

theorem T.parent (t : T V up x ns k c) (hx : x ≠ .null) : (V x).up = up := by
  obtain ⟨_, _, _, _, _, _, _, e, _⟩ := t.inv hx .left
  exact e

theorem T.dark (t : T V up x ns k c) (hx : x ≠ .null) : (V x).dark = c := by
  obtain ⟨_, _, _, _, _, _, _, _, e, _⟩ := t.inv hx .left
  exact e

theorem Ctx.inv (t : Ctx V hdr u x pre post h c) :
    (u = hdr ∧ (V hdr).up = x ∧ pre = [] ∧ post = [] ∧ c = false) ∨
    ∃ g p k d pre' post' ss sc pd, u = start p ∧ (V u).up = g ∧ (V u).dark = c ∧ (V u).kid d = x ∧
      T V u ((V u).kid d.other) ss h sc ∧ (c = true ∨ sc = true ∧ pd = true) ∧ k = h + c.toNat ∧
      Ctx V hdr g u pre' post' k pd ∧ pre = before d pre' ss p ∧ post = behind d p ss post' := by
  cases t with
  | top hu hr h1 h2 h3 => exact .inl ⟨hu, hr, h1, h2, h3⟩
  | @down _ _ g p _ k d pre' post' _ _ ss _ sc pd hu hg hc hk hs hb hh above h1 h2 =>
    exact .inr ⟨g, p, k, d, pre', post', ss, sc, pd, hu, hg, hc, hk, hs, hb, hh, above, h1, h2⟩

theorem Turned.header {d : Side} (t : Turned V W hdr u x y d) (h1 : hdr ≠ x) (h2 : hdr ≠ y) (h3 : hdr ≠ (V y).kid d) :
    (W hdr).kid = (V hdr).kid ∧ (W hdr).dark = (V hdr).dark := by
  by_cases e : u = hdr
  · subst e
    exact ⟨t.top rfl, t.dark⟩
  · rw [t.other hdr h1 h2 h3 (Ne.symm e)]
    exact ⟨rfl, rfl⟩

theorem Runs.isRed {s : Site} {Q : Bool → (Ptr → Cell) → Prop} (t : T V up x ns k c) (h : ∀ b ∈ ns, start b ∈ cs)
    (q : Q (!c) V) : Runs cs V (isRed x s) Q := by
  unfold CxxMaps.isRed
  by_cases hx : x = .null
  · obtain ⟨_, _, rfl⟩ := t.empty hx
    subst hx
    exact .pure q
  · rw [isNull_of hx]
    simp only [Bool.false_eq_true, ite_false]
    step .color ((t.within h).resolve_left hx)
    rw [paint_eq, t.dark hx]
    exact .pure q

/-- The loop ends below a black node. -/
theorem Runs.stop {s : Site} {next : Ptr → M Unit} {Q : Unit → (Ptr → Cell) → Prop} (hh : hdr ∈ cs) (hy : y ∈ cs)
    (hr : (V hdr).up = .null ∨ (V hdr).up ∈ cs) (hp : (V y).up ∈ cs) (hd : (V (V y).up).dark = true) (q : Q () V) :
    Runs cs V (fixStep hdr s next y) Q := by
  unfold fixStep
  step .parent hh
  step .eq (.inr hy) hr
  by_cases e : y = (V hdr).up
  · simp only [decide_eq_true e, ite_true]
    exact .pure q
  · simp only [decide_eq_false e, Bool.false_eq_true, ite_false]
    step .parent hy
    step .color hp
    simp only [paint_ne, hd, ite_true]
    exact .pure q
end

/-- The whole tree is as it should be, except that its root may be red. -/
structure Done (V W : Ptr → Cell) (hdr : Ptr) (all : List Nat) : Prop where
  tree : ∃ k c, T W hdr (W hdr).up all k c
  kid : (W hdr).kid = (V hdr).kid
  dark : (W hdr).dark = (V hdr).dark

/-- The end of the loop: `q`, on side `d` of `g`, takes the place of `g`, and both get the colour of the other. -/
theorem Runs.finish {hdr : Ptr} {cs : List Ptr} {all pre post ls ms us : List Nat} {V : Ptr → Cell} {gg g q y : Ptr}
    {gb qb h n : Nat} {pd : Bool} {s : Site} (E : Env hdr cs all) (d : Side) (hg : g = start gb) (hq : q = start qb)
    (hy : y ≠ .null) (gu : (V g).up = gg) (gk : (V g).kid d = q)
    (uncle : T V g ((V g).kid d.other) us h true) (_ : (V q).up = g) (qk : (V q).kid d = y)
    (low : T V q y ls h false) (mid : T V q ((V q).kid d.other) ms h true) (above : Ctx V hdr gg g pre post (h + 1) pd)
    (hall : pre ++ seq d (seq d ls qb ms) gb us ++ post = all) :
    Runs cs V (StdTree.parent y s >>= fun q => StdTree.setColor q StdTree.black s >>= fun _ =>
      StdTree.setColor g StdTree.red s >>= fun _ => StdTree.rotate d.other g hdr s >>= fun _ =>
        M.loop (fixStep hdr s) (n + 1) y) fun _ W => Done V W hdr all := by
  have perm : List.Perm all (gb :: qb :: (ls ++ (ms ++ (us ++ (pre ++ post))))) := by
    rw [← hall]
    exact List.perm_iff_count.2 fun a => by
      cases d <;> simp only [seq, List.count_append, List.count_cons] <;> omega
  have hd := perm.nodup_iff.1 E.once
  have mem : ∀ z ∈ gb :: qb :: (ls ++ (ms ++ (us ++ (pre ++ post)))), z ∈ all := fun z hz => perm.mem_iff.2 hz
  have hgc : g ∈ cs := hg ▸ E.node gb (mem gb (by simp))
  have hqc : q ∈ cs := hq ▸ E.node qb (mem qb (by simp))
  have hyc : y ∈ cs := (low.within fun b hb => E.node b (mem b (by simp [hb]))).resolve_left hy
  have hd' : (gb :: qb :: (ms ++ (pre ++ post))).Nodup := by
    simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at hd ⊢
    grind
  simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at hd
  have g0 : g ≠ .null := hg ▸ start_ne gb
  have q0 : q ≠ .null := hq ▸ start_ne qb
  have gq : g ≠ q := by
    rw [hg, hq]
    exact fun e => hd.1.1 (start_inj e)
  have hdg : hdr ≠ g := hg ▸ E.own gb
  have hdq : hdr ≠ q := hq ▸ E.own qb
  have lg : Far ls g := .at hg (by grind)
  have lq : Far ls q := .at hq (by grind)
  have lm : Far ls ((V q).kid d.other) := mid.far (by grind)
  have lu : Far ls gg := above.far E (by grind)
  have mg : Far ms g := .at hg (by grind)
  have mq : Far ms q := .at hq (by grind)
  have mu : Far ms gg := above.far E (by grind)
  have ug : Far us g := .at hg (by grind)
  have uq : Far us q := .at hq (by grind)
  have um : Far us ((V q).kid d.other) := mid.far (by grind)
  have uu : Far us gg := above.far E (by grind)
  have pg : Far (pre ++ post) g := .at hg (by grind)
  have pq : Far (pre ++ post) q := .at hq (by grind)
  have Mg := mid.root_off mg g0
  have Mq := mid.root_off mq q0
  have hdM : hdr ≠ (V q).kid d.other := (mid.root_off E.far E.real).symm
  step .parent hyc
  rw [low.parent hy]
  step .setBlack hqc
  refine .bind (.setRed hgc ?_)
  try dsimp only
  generalize hV2 : put' (put' V q _) g _ = V2
  have v1 : V2 g = { V g with dark := false } := by rw [← hV2, put_self, put_other gq]
  have v2 : V2 q = { V q with dark := true } := by rw [← hV2, put_other gq.symm, put_self]
  have v3 : ∀ z, z ≠ g → z ≠ q → V2 z = V z := fun z h1 h2 => by rw [← hV2, put_other h1, put_other h2]
  clear hV2
  have above2 : Ctx V2 hdr gg g pre post (h + 1) pd :=
    above.same (fun z hz => v3 _ (pg z hz) (pq z hz)) (by rw [v3 hdr hdg hdq])
  have mid2 : T V2 q ((V2 q).kid d.other) ms h true := by
    rw [v2]
    exact mid.same fun z hz => v3 _ (mg z hz) (mq z hz)
  refine .bind (.rotate E above2 hg hq (by rw [v1]; exact gu) (d := d.other) (by rw [other_other, v1]; exact gk) mid2 hd'
    (fun z hz => mem z (by simp only [List.mem_cons, List.mem_append] at hz ⊢; grind)) s fun W t tu => ?_)
  have hh := tu.header hdg hdq (by rw [v2]; exact hdM)
  rw [v3 hdr hdg hdq] at hh
  have w1 : W q = ⟨true, gg, fun e => if e = d.other then g else (V q).kid e⟩ := by rw [tu.upper, v2]
  have w2 : W g = ⟨false, q, fun e => if e = d then (V q).kid d.other else (V g).kid e⟩ := by
    rw [tu.lower, v1, v2, other_other]
  have w3 : (V q).kid d.other ≠ .null → W ((V q).kid d.other) = { V ((V q).kid d.other) with up := g } := by
    intro h0
    have := tu.inner (by rw [v2]; exact h0)
    rw [v2] at this
    rw [← v3 _ Mg Mq]
    exact this
  have wo : ∀ z, z ≠ g → z ≠ q → z ≠ (V q).kid d.other → z ≠ gg → W z = V z := fun z h1 h2 h3 h4 => by
    rw [tu.other z h1 h2 (by rw [v2]; exact h3) h4, v3 z h1 h2]
  clear tu above2 mid2 v1 v2 v3
  have tl : T W q y ls h false := low.same fun z hz => wo _ (lg z hz) (lq z hz) (lm z hz) (lu z hz)
  have tm : T W g ((V q).kid d.other) ms h true :=
    mid.under (by grind) (fun z hz hne => wo _ (mg z hz) (mq z hz) hne (mu z hz)) w3
  have ts : T W g ((V g).kid d.other) us h true := uncle.same fun z hz => wo _ (ug z hz) (uq z hz) (um z hz) (uu z hz)
  have tg : T W q g (seq d ms gb us) h false :=
    T.of (V := W) (h := h) (c := false) d hg (by rw [w2]) (by rw [w2]) (by rw [w2]; simpa using tm) (by rw [w2]; simpa using ts)
      (.inr ⟨rfl, rfl⟩)
  have tq : T W gg q (seq d ls qb (seq d ms gb us)) (h + 1) true :=
    T.of (V := W) (h := h) (c := true) d hq (by rw [w1]) (by rw [w1]) (by rw [w1]; simpa [ne_other, qk] using tl) (by rw [w1]; simpa using tg) (.inl rfl)
  obtain ⟨k, whole⟩ := t.plug tq (.inl rfl)
  rw [show pre ++ seq d ls qb (seq d ms gb us) ++ post = all by rw [← hall]; cases d <;> simp [seq]] at whole
  refine .stop E.header hyc (whole.within E.node) (by rw [tl.parent hy]; exact hqc) (by rw [tl.parent hy, w1])
    ⟨⟨k, true, whole⟩, hh.1, hh.2⟩

/-- The loop turns a tree with a red node `x` that may have a red parent into one without. -/
theorem Runs.fixed {hdr : Ptr} {cs : List Ptr} {all : List Nat} {s : Site} (E : Env hdr cs all) : ∀ (n : Nat)
    {V : Ptr → Cell} {u x : Ptr} {a h : Nat} {pre' post' ns : List Nat} {c : Bool}, (pre' ++ post').length + 2 ≤ n →
    x = start a → T V u x ns h false → Ctx V hdr u x pre' post' h c → pre' ++ ns ++ post' = all →
    Runs cs V (M.loop (fixStep hdr s) n x) fun _ W => Done V W hdr all := by
  intro n
  induction n with
  | zero =>
    intro V u x a h pre' post' ns c hn
    omega
  | succ n ih =>
    intro V u x a h pre' post' ns c hn hxa tree ctx hall
    show Runs cs V (fixStep hdr s (M.loop (fixStep hdr s) n) x) _
    have x0 : x ≠ .null := hxa ▸ start_ne a
    have perm : List.Perm all (ns ++ (pre' ++ post')) := by
      rw [← hall]
      exact List.perm_iff_count.2 fun a => by simp only [List.count_append]; omega
    have hd := List.nodup_append.1 (perm.nodup_iff.1 E.once)
    have mem : ∀ z, z ∈ ns ∨ z ∈ pre' ++ post' → z ∈ all := fun z hz => perm.mem_iff.2 (List.mem_append.2 hz)
    have hxc : x ∈ cs := (tree.within fun b hb => E.node b (mem b (.inl hb))).resolve_left x0
    have xfar : Far (pre' ++ post') x := tree.far fun z hz hz' => hd.2.2 z hz' z hz rfl
    unfold fixStep
    step .parent E.header
    rcases ctx.inv with ⟨rfl, hr, rfl, rfl, rfl⟩ |
      ⟨g, p, k, e, pre, post, ss, sc, pd, hu, hg, hc, hk, hs, hb, hh, above, h1, h2⟩
    · rw [hr]
      step .eq (.inr hxc) (.inr hxc)
      simp only [decide_true, ite_true]
      exact .pure ⟨⟨h, false, by rw [hr, ← hall]; simpa using tree⟩, rfl, rfl⟩
    have hrt : ∃ b ∈ pre' ++ post', (V hdr).up = start b :=
      ctx.root.resolve_left fun e' => E.own p (e'.1.symm.trans hu)
    obtain ⟨r, hrm, hre⟩ := hrt
    have hne : x ≠ (V hdr).up := by
      rw [hre]
      exact (xfar r hrm).symm
    step .eq (.inr hxc) (.inr (hre ▸ E.node r (mem r (.inr hrm))))
    simp only [decide_eq_false hne, Bool.false_eq_true, ite_false]
    have huc : u ∈ cs := ctx.up_in E fun b hb => mem b (.inr hb)
    step .parent hxc
    rw [tree.parent x0]
    step .color huc
    rw [hc]
    simp only [paint_ne]
    cases c with
    | true =>
      simp only [ite_true]
      obtain ⟨k', w⟩ := ctx.plug tree (.inr rfl)
      exact .pure ⟨⟨k', true, hall ▸ w⟩, rfl, rfl⟩
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      obtain ⟨rfl, rfl⟩ := hb.resolve_left (by decide)
      obtain rfl : k = h := hh
      rcases above.inv with ⟨_, _, _, _, h⟩ |
        ⟨gg, gb, k2, d, pre2, post2, us, uc, pd2, hgs, hgu, hgd, hgk, hus, _, hk2, above2, h3, h4⟩
      · cases h
      obtain rfl : k2 = k + 1 := hk2
      subst h1 h2 h3 h4
      have perm2 : List.Perm all (gb :: p :: (ns ++ (ss ++ (us ++ (pre2 ++ post2))))) := by
        rw [← hall]
        exact List.perm_iff_count.2 fun z => by
          cases d <;> cases e <;>
            simp only [before, behind, List.count_append, List.count_cons, List.count_nil] <;> omega
      have nd := perm2.nodup_iff.1 E.once
      have mem2 : ∀ z ∈ gb :: p :: (ns ++ (ss ++ (us ++ (pre2 ++ post2)))), z ∈ all := fun z hz => perm2.mem_iff.2 hz
      have hn2 : (pre2 ++ post2).length + 2 ≤ n := by
        cases d <;> cases e <;> simp [before, behind] at hn ⊢ <;> omega
      simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at nd
      have hgc : g ∈ cs := hgs ▸ E.node gb (mem2 gb (by simp))
      have g0 : g ≠ .null := hgs ▸ start_ne gb
      have u0 : u ≠ .null := hu ▸ start_ne p
      have gu : g ≠ u := by
        rw [hgs, hu]
        exact fun e => nd.1.1 (start_inj e)
      have hdg : hdr ≠ g := hgs ▸ E.own gb
      have hdu : hdr ≠ u := hu ▸ E.own p
      have usc : ∀ b ∈ us, start b ∈ cs := fun b hb => E.node b (mem2 b (by simp [hb]))
      have ug : Far us g := .at hgs (by grind)
      have uu : Far us u := .at hu (by grind)
      have Wg := hus.root_off ug g0
      have Wu := hus.root_off uu u0
      step .parent huc
      rw [hg]
      step .child hgc
      have kg : (V g).kid .left = .null ∨ (V g).kid .left ∈ cs := by
        rcases side_or d .left with e | e
        · rw [e, hgk]
          exact .inr huc
        · rw [e]
          exact hus.within usc
      step .eq (.inr huc) kg
      have side : (if decide (u = (V g).kid .left) = true then Side.left else Side.right) = d := by
        cases d
        · simp [hgk]
        · have : u ≠ (V g).kid .left := Wu.symm
          simp [this]
      rw [side]
      clear kg side
      unfold fixRed
      step .child hgc
      refine .bind (.isRed hus usc ?_)
      cases uc with
      | false =>
        -- Both children of `g` are red: they become black and `g` red, and the loop goes on at `g`.
        simp only [Bool.not_false, ite_true]
        obtain ⟨w, hw⟩ : ∃ w, w = (V g).kid d.other := ⟨_, rfl⟩
        rw [← hw] at hus Wg Wu ⊢
        have w0 : w ≠ .null := fun h => by cases (hus.empty h).2.2
        have hwc : w ∈ cs := (hus.within usc).resolve_left w0
        have hdw : hdr ≠ w := (hus.root_off E.far E.real).symm
        step .setBlack huc
        step .setBlack hwc
        refine .bind (.setRed hgc ?_)
        try dsimp only
        generalize hW : put' (put' (put' V u _) w _) g _ = W
        have w1 : W g = ⟨false, gg, (V g).kid⟩ := by rw [← hW, put_self, put_other Wg.symm, put_other gu, hgu]
        have w2 : W u = ⟨true, g, (V u).kid⟩ := by rw [← hW, put_other gu.symm, put_other Wu.symm, put_self, hg]
        have w3 : W w = { V w with dark := true } := by rw [← hW, put_other Wg, put_self, put_other Wu]
        have wo : ∀ z, z ≠ g → z ≠ u → z ≠ w → W z = V z := fun z h1 h2 h3 => by
          rw [← hW, put_other h1, put_other h3, put_other h2]
        clear hW
        have far : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ gb ∧ z ≠ p ∧ z ∉ us) → ∀ z ∈ zs, W (start z) = V (start z) :=
          fun zs h z hz => wo _ (Far.at hgs (fun z hz => (h z hz).1) z hz) (Far.at hu (fun z hz => (h z hz).2.1) z hz)
            (hus.far (fun z hz => (h z hz).2.2) z hz)
        have tx : T W u x ns k false := tree.same (far _ (by grind))
        have ts : T W u ((V u).kid e.other) ss k true := hs.same (far _ (by grind))
        have tp : T W g u (seq e ns p ss) (k + 1) true :=
          .of e hu (by rw [w2]) (by rw [w2]) (by rw [w2]; show T W u ((V u).kid e) ns k false; rw [hk]; exact tx)
            (by rw [w2]; exact ts) (.inl rfl)
        have tw : T W g w us (k + 1) true := by
          have := hus.redo (W := W) (v := g) (c' := true) (by grind) w0 (fun b hb h => wo _ (ug b hb) (uu b hb) h)
            (by rw [w3]; exact hus.parent w0) (by rw [w3]) (by rw [w3]) (.inl rfl)
          simpa using this
        have tg : T W gg g (seq d (seq e ns p ss) gb us) (k + 1) false :=
          .of (V := W) (h := k + 1) d hgs (by rw [w1]) (by rw [w1]) (by rw [w1]; show T W g ((V g).kid d) _ _ true; rw [hgk]; exact tp)
            (by rw [w1]; show T W g ((V g).kid d.other) _ _ true; rw [← hw]; exact tw) (.inr ⟨rfl, rfl⟩)
        have hh : W hdr = V hdr := wo _ hdg hdu hdw
        refine (ih hn2 hgs tg (above2.same (far _ (by grind)) (by rw [hh])) ?_).mono fun _ W2 q =>
          ⟨q.tree, q.kid.trans (by rw [hh]), q.dark.trans (by rw [hh])⟩
        rw [← hall]
        cases d <;> cases e <;> simp [before, behind, seq]
      | true =>
        -- The other child of `g` is black: `g` is rotated away from `u`, after `u` if `x` is on the inner side.
        simp only [Bool.not_true, Bool.false_eq_true, ite_false]
        obtain ⟨n, rfl⟩ : ∃ n', n = n' + 1 := ⟨n - 1, by omega⟩
        clear ih
        step .child huc
        rcases side_or d e with rfl | rfl
        · have far : Far ss x := fun z hz => xfar z (by cases e <;> simp [before, behind, hz])
          have hsx : x ≠ (V u).kid e.other := (hs.root_off far x0).symm
          step .eq (.inr hxc) (hs.within fun b hb => E.node b (mem2 b (by simp [hb])))
          simp only [decide_eq_false hsx, Bool.false_eq_true, ite_false]
          step .pure
          refine .finish E e hgs hu x0 hgu hgk hus hg hk tree hs above2 ?_
          rw [← hall]
          cases e <;> simp [before, behind, seq]
        · rw [other_other] at hs
          rw [hk]
          step .eq (.inr hxc) (.inr hxc)
          simp only [decide_true, ite_true]
          obtain ⟨a', bs, os, hb', c1, c2, hx', _, hxd, tb, to, hcol, hns, hkeq⟩ := tree.inv x0 d
          obtain ⟨rfl, rfl⟩ := hcol.resolve_left (by decide)
          obtain rfl : k = hb' := hkeq
          subst hns
          have perm3 : List.Perm all (gb :: p :: a' :: (bs ++ (os ++ (ss ++ (us ++ (pre2 ++ post2)))))) := by
            rw [← hall]
            exact List.perm_iff_count.2 fun z => by
              cases d <;> simp only [before, behind, seq, StdTree.Side.other, List.count_append, List.count_cons,
                List.count_nil] <;> omega
          have nd := perm3.nodup_iff.1 E.once
          have mem3 : ∀ z ∈ gb :: p :: a' :: (bs ++ (os ++ (ss ++ (us ++ (pre2 ++ post2))))), z ∈ all :=
            fun z hz => perm3.mem_iff.2 hz
          have nda : (before d pre2 us gb ++ behind d gb us post2).Nodup :=
            (hole_perm d pre2 us gb post2).nodup_iff.2 (nd.sublist (.cons_cons _ (.cons _ (.cons _
              ((List.sublist_append_right ss _).trans ((List.sublist_append_right os _).trans
                (List.sublist_append_right bs _)))))))
          have ndr : (p :: a' :: (bs ++ (before d pre2 us gb ++ behind d gb us post2))).Nodup := by
            have q : List.Perm (p :: a' :: (bs ++ (before d pre2 us gb ++ behind d gb us post2)))
                (gb :: p :: a' :: (bs ++ (us ++ (pre2 ++ post2)))) :=
              List.perm_iff_count.2 fun z => by
                cases d <;> simp only [before, behind, List.count_append, List.count_cons,
                  List.count_nil] <;> omega
            exact q.nodup_iff.2 (nd.sublist (.cons_cons _ (.cons_cons _ (.cons_cons _
              (((List.sublist_append_right ss _).trans (List.sublist_append_right os _)).append_left bs)))))
          have ama : ∀ z ∈ before d pre2 us gb ++ behind d gb us post2, z = gb ∨ z ∈ us ∨ z ∈ pre2 ∨ z ∈ post2 :=
            fun z hz => by
              have h := (hole_perm d pre2 us gb post2).mem_iff.1 hz
              simpa only [List.mem_cons, List.mem_append] using h
          simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or, List.nodup_append] at nd
          refine .bind (.rotate E above hu hx' hg hk tb ndr (fun z hz => mem3 z (by
            simp only [List.mem_cons, List.mem_append (s := bs)] at hz
            simp only [List.mem_cons, List.mem_append]
            grind)) s fun W t tu => ?_)
          try dsimp only
          have ux : u ≠ x := by
            rw [hu, hx']
            exact fun e => nd.2.1.1 (start_inj e)
          have gx : g ≠ x := by
            rw [hgs, hx']
            exact fun e => nd.1.2.1 (start_inj e)
          have hdx : hdr ≠ x := hx' ▸ E.own a'
          have hdB : hdr ≠ (V x).kid d := (tb.root_off E.far E.real).symm
          have gB : g ≠ (V x).kid d := (tb.root_off (.at hgs (by grind)) g0).symm
          have hh := tu.header hdu hdx hdB
          have ng := tu.node (Ne.symm hdg)
          have w1 : W x = ⟨false, g, fun e => if e = d then u else (V x).kid e⟩ := by rw [tu.upper]; simp [hxd]
          have w2 : W u = ⟨false, x, fun e => if e = d.other then (V x).kid d else (V u).kid e⟩ := by rw [tu.lower]; simp [hc]
          have far : ∀ zs : List Nat, (∀ z ∈ zs, z ≠ gb ∧ z ≠ p ∧ z ≠ a' ∧ z ∉ bs) → ∀ z ∈ zs, W (start z) = V (start z) :=
            fun zs h z hz => tu.other _ (Far.at hu (fun z hz => (h z hz).2.1) z hz)
              (Far.at hx' (fun z hz => (h z hz).2.2.1) z hz) (tb.far (fun z hz => (h z hz).2.2.2) z hz)
              (Far.at hgs (fun z hz => (h z hz).1) z hz)
          have t1 : T W u ((V x).kid d) bs k true := tb.under (by grind) (fun z hz h => tu.other _
            (Far.at hu (by grind) z hz) (Far.at hx' (by grind) z hz) h (Far.at hgs (by grind) z hz)) tu.inner
          have t2 : T W u ((V u).kid d) ss k true := hs.same (far _ (by grind))
          have t3 : T W x u (seq d ss p bs) k false :=
            .of (V := W) (h := k) d hu (by rw [w2]) (by rw [w2]) (by rw [w2]; simpa [ne_other] using t2) (by rw [w2]; simpa using t1)
              (.inr ⟨rfl, rfl⟩)
          have t4 : T W x ((V x).kid d.other) os k true := to.same (far _ (by grind))
          have t5 : T W g ((V g).kid d.other) us k true := hus.same (far _ (by grind))
          have w4 : (W g).kid d = x := by rw [ng.2, hgk]; simp
          have w5 : (W g).kid d.other = (V g).kid d.other := by rw [ng.2]; simp [Wu]
          refine (Runs.finish E d hgs hx' u0 (ng.1.trans hgu) w4 (by rw [w5]; exact t5) (by rw [w1]) (by rw [w1]; simp) t3
            (by rw [w1]; simpa using t4) (above2.same (far _ (by grind)) (by rw [tu.other hdr hdu hdx hdB hdg])) ?_).mono fun _ W2 q =>
              ⟨q.tree, q.kid.trans hh.1, q.dark.trans hh.2⟩
          rw [← hall]
          cases d <;> simp [before, behind, seq, StdTree.Side.other]

/-- The nodes `all` are a tree below `hdr` as the library wants it, and the header's other members are as before. -/
structure Fixed (V W : Ptr → Cell) (hdr : Ptr) (all : List Nat) : Prop where
  tree : ∃ k, T W hdr (W hdr).up all k true
  kid : (W hdr).kid = (V hdr).kid
  dark : (W hdr).dark = (V hdr).dark

theorem Runs.recolor {hdr : Ptr} {cs : List Ptr} {all : List Nat} {s : Site} (E : Env hdr cs all) {V : Ptr → Cell} {u x : Ptr}
    {a h : Nat} {pre post ns : List Nat} {c : Bool} (hx : x = start a) (tree : T V u x ns h false)
    (ctx : Ctx V hdr u x pre post h c) (hall : pre ++ ns ++ post = all) :
    Runs cs V (StdTree.recolor x hdr s) fun _ W => Fixed V W hdr all := by
  have h0 : ns ≠ [] := by
    rintro rfl
    rcases tree.root with e | ⟨_, hb, _⟩
    · exact start_ne a (hx.symm.trans e)
    · cases hb
  have hl : (pre ++ post).length + 1 ≤ all.length := by
    have := List.length_pos_iff.2 h0
    rw [← hall]
    simp only [List.length_append]
    omega
  rw [recolor_eq]
  refine .bind (.nodes E.once E.node fun n hn => ?_)
  refine .bind ((Runs.fixed E n (by omega) hx tree ctx hall).mono fun _ W q => ?_)
  obtain ⟨⟨k, c, t⟩, q1, q2⟩ := q
  step .parent E.header
  have r0 : (W hdr).up ≠ .null := fun e => by
    have := (t.empty e).1
    rw [← hall] at this
    simp [h0] at this
  have rc : (W hdr).up ∈ cs := (t.within E.node).resolve_left r0
  have hr : hdr ≠ (W hdr).up := (t.root_off E.far E.real).symm
  refine .setBlack rc ⟨Exists.intro (k - c.toNat + Bool.toNat true) ?_, ?_, ?_⟩
  · rw [put_other hr]
    exact t.redo E.once r0 (fun b _ h => put_other h) (by rw [put_self]; exact t.parent r0) (by rw [put_self]) (by rw [put_self])
      (.inl rfl)
  · rw [put_other hr]
    exact q1
  · rw [put_other hr]
    exact q2

end CxxMaps
