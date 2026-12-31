import AppsecReviewProof.Maps.Tree
/-! `replace` and `rotate` of the library on a red-black tree. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)
open Rules

/-- What `replace` does: where the tree had `x` below `u` it has `y`. -/
structure Swap (V W : Ptr → Cell) (hdr u x y : Ptr) : Prop where
  other : ∀ z, z ≠ u → W z = V z
  dark : (W u).dark = (V u).dark
  top : u = hdr → (W u).up = y ∧ (W u).kid = (V u).kid
  node : u ≠ hdr → (W u).up = (V u).up ∧ ∀ e, (W u).kid e = if (V u).kid e = x then y else (V u).kid e

section
variable {hdr : Ptr} {cs : List Ptr} {all pre post : List Nat} {V : Ptr → Cell} {u x y : Ptr} {a h : Nat} {pd : Bool}

theorem Ctx.up_in (t : Ctx V hdr u x pre post h pd) (E : Env hdr cs all) (hall : ∀ b ∈ pre ++ post, b ∈ all) : u ∈ cs := by
  rcases t.up_mem with e | ⟨b, hb, e⟩
  · exact e ▸ E.header
  · exact e ▸ E.node b (hall b hb)

theorem Runs.replace (E : Env hdr cs all) (t : Ctx V hdr u x pre post h pd) (hx : x = start a) (hxc : x ∈ cs)
    (ha : a ∉ pre ++ post) (hall : ∀ b ∈ pre ++ post, b ∈ all) (hd : (pre ++ post).Nodup) (hu : (V x).up = u) (d : Side)
    (s : Site) {Q : Unit → (Ptr → Cell) → Prop}
    (q : ∀ W, Ctx W hdr u y pre post h pd → Swap V W hdr u x y → Q () W) : Runs cs V (StdTree.replace d x y hdr s) Q := by
  have hne : ∀ z, (z = .null ∨ ∃ b ∈ pre ++ post, z = start b) → z ≠ x := by
    rintro z (e' | ⟨b, hb, e'⟩) e
    · exact start_ne a (hx.symm.trans (e.symm.trans e'))
    · exact ha (start_inj (hx.symm.trans (e.symm.trans e')) ▸ hb)
  have hroot := t.root
  have huc := t.up_in E hall
  unfold StdTree.replace
  cases t with
  | top hu' hr h1 h2 h3 =>
    obtain rfl := hu'
    step .parent E.header
    rw [hr]
    step .eq (.inr hxc) (.inr hxc)
    simp only [decide_true, ite_true]
    exact .setParent E.header (q _ (.top rfl (by rw [put_self]) h1 h2 h3)
      ⟨fun z hz => put_other hz, by rw [put_self], fun _ => by rw [put_self]; exact ⟨rfl, rfl⟩, fun e => absurd rfl e⟩)
  | @down _ _ g b _ k e pre post _ _ ss _ sc pd hu' hg hc hk hs hb hh above h1 h2 =>
    subst h1 h2
    have hp := (hole_perm e pre ss b post).nodup_iff.1 hd
    simp only [List.nodup_cons, List.nodup_append, List.mem_append, not_or] at hp
    have hbu : ∀ z, z ≠ b → start z ≠ u := fun z hz e => hz (start_inj (e.trans hu'))
    have hsib : (V u).kid e.other ≠ x := hne _ (hs.root.imp id fun ⟨z, hz, e⟩ => ⟨z, hole_mem (.inr (.inl hz)), e⟩)
    have hsc : (V u).kid e.other = .null ∨ (V u).kid e.other ∈ cs :=
      hs.root.imp id fun ⟨z, hz, e⟩ => e ▸ E.node z (hall z (hole_mem (.inr (.inl hz))))
    have hr : ∃ z ∈ before e pre ss b ++ behind e b ss post, (V hdr).up = start z :=
      hroot.resolve_left fun e' => E.own b (e'.1.symm.trans hu')
    have fin : Q () (put' V u { V u with kid := fun f => if f = e then y else (V u).kid f }) := by
      refine q _ (.down e hu' (by rw [put_self]; exact hg) (by rw [put_self]; exact hc) (by rw [put_self]; simp) ?_ hb hh
        (above.same (fun z hz => put_other (hbu z ?_)) (by rw [put_other fun e' => E.own b (e'.trans hu')])) rfl rfl) ⟨?_, ?_, ?_, ?_⟩
      · rw [put_self]
        simp only [other_ne, ite_false]
        exact hs.same fun z hz => put_other (hbu z fun e' => hp.1.1 (e' ▸ hz))
      · rintro rfl
        rcases List.mem_append.1 hz with hz | hz
        · exact hp.1.2.1 hz
        · exact hp.1.2.2 hz
      · exact fun z hz => put_other hz
      · rw [put_self]
      · exact fun e' => absurd (e'.symm.trans hu') (E.own b)
      · intro _
        rw [put_self]
        refine ⟨rfl, fun f => ?_⟩
        rcases side_or e f with rfl | rfl
        · simp [hk]
        · simp [hsib]
    step .parent E.header
    step .eq (.inr hxc) (.inr (by obtain ⟨z, hz, e'⟩ := hr; exact e' ▸ E.node z (hall z hz)))
    have h1 : decide (x = (V hdr).up) = false := decide_eq_false (hne _ (.inr hr)).symm
    simp only [h1, Bool.false_eq_true, ite_false]
    step .parent hxc
    rw [hu]
    step .child huc
    rcases side_or e d with rfl | rfl
    · rw [hk]
      step .eq (.inr hxc) (.inr hxc)
      simp only [decide_true, ite_true]
      exact .setChild huc fin
    · step .eq (.inr hxc) hsc
      simp only [decide_eq_false hsib.symm, Bool.false_eq_true, ite_false, other_other]
      exact .setChild huc fin
end

/-! ### Rotating -/

theorem bind_congr {α β : Type} {x : M α} {f g : α → M β} (h : ∀ a, f a = g a) : (x >>= f) = (x >>= g) := by
  rw [funext h]

/-- `x` becomes the parent of `c`, if there is a `c`. -/
def link (c x : Ptr) (s : Site) : M Unit := if c.isNull then pure () else StdTree.setParent c x s

theorem rotate_eq (d : Side) (x hdr : Ptr) (s : Site) : StdTree.rotate d x hdr s =
    (StdTree.child d.other x s >>= fun y => StdTree.child d y s >>= fun b => StdTree.setChild d.other x b s >>= fun _ =>
      StdTree.child d y s >>= fun c => link c x s >>= fun _ => StdTree.parent x s >>= fun u => StdTree.setParent y u s >>= fun _ =>
      StdTree.replace d x y hdr s >>= fun _ => StdTree.setChild d y x s >>= fun _ => StdTree.setParent x y s) := by
  unfold StdTree.rotate link
  refine bind_congr fun y => bind_congr fun b => bind_congr fun _ => bind_congr fun c => ?_
  cases c.isNull <;> rfl

theorem Runs.link {cs : List Ptr} {V : Ptr → Cell} {c x : Ptr} {s : Site} {Q : Unit → (Ptr → Cell) → Prop}
    (hc : c = .null ∨ c ∈ cs) (q : ∀ W, (c ≠ .null → W c = { V c with up := x }) → (∀ z, z ≠ c → W z = V z) → Q () W) :
    Runs cs V (link c x s) Q := by
  unfold CxxMaps.link
  by_cases h : c = .null
  · subst h
    exact .pure (q V (fun h => absurd rfl h) fun _ _ => rfl)
  · rw [isNull_of h]
    exact .setParent (hc.resolve_left h) (q _ (fun _ => put_self ..) fun z hz => put_other hz)

/-- What `rotate` does: `y`, the child of `x` opposite to side `d`, takes the place of `x` below `u`, `x` becomes its
child on side `d` and gets its child on that side. -/
structure Turned (V W : Ptr → Cell) (hdr u x y : Ptr) (d : Side) : Prop where
  other : ∀ z, z ≠ x → z ≠ y → z ≠ (V y).kid d → z ≠ u → W z = V z
  upper : W y = { V y with up := u, kid := fun e => if e = d then x else (V y).kid e }
  lower : W x = { V x with up := y, kid := fun e => if e = d.other then (V y).kid d else (V x).kid e }
  inner : (V y).kid d ≠ .null → W ((V y).kid d) = { V ((V y).kid d) with up := x }
  dark : (W u).dark = (V u).dark
  top : u = hdr → (W u).kid = (V u).kid
  node : u ≠ hdr → (W u).up = (V u).up ∧ ∀ e, (W u).kid e = if (V u).kid e = x then y else (V u).kid e

/-- `replace` below a node, where nothing has to be known about the rest of the tree. -/
theorem Runs.replace_in {hdr : Ptr} {cs : List Ptr} {V : Ptr → Cell} {u x y : Ptr} {e : Side} (hh : hdr ∈ cs) (hxc : x ∈ cs)
    (huc : u ∈ cs) (hu : (V x).up = u) (hr : (V hdr).up ∈ cs) (rx : x ≠ (V hdr).up) (uh : u ≠ hdr) (hk : (V u).kid e = x)
    (hs : (V u).kid e.other = .null ∨ (V u).kid e.other ∈ cs) (sx : (V u).kid e.other ≠ x) (d : Side) (s : Site) :
    Runs cs V (StdTree.replace d x y hdr s) fun _ W => Swap V W hdr u x y := by
  have fin : Swap V (put' V u { V u with kid := fun f => if f = e then y else (V u).kid f }) hdr u x y := by
    refine ⟨fun z hz => put_other hz, by rw [put_self], fun e' => absurd e' uh, fun _ => ?_⟩
    rw [put_self]
    refine ⟨rfl, fun f => ?_⟩
    rcases side_or e f with rfl | rfl
    · simp [hk]
    · simp [sx]
  unfold StdTree.replace
  step .parent hh
  step .eq (.inr hxc) (.inr hr)
  simp only [decide_eq_false rx, Bool.false_eq_true, ite_false]
  step .parent hxc
  rw [hu]
  step .child huc
  rcases side_or e d with rfl | rfl
  · rw [hk]
    step .eq (.inr hxc) (.inr hxc)
    simp only [decide_true, ite_true]
    exact .setChild huc fin
  · step .eq (.inr hxc) hs
    simp only [decide_eq_false sx.symm, Bool.false_eq_true, ite_false, other_other]
    exact .setChild huc fin

/-- `rotate`, given what its call of `replace` does. -/
theorem Runs.turn {hdr : Ptr} {cs : List Ptr} {V : Ptr → Cell} {u x y : Ptr} {d : Side} {R : (Ptr → Cell) → Prop} {s : Site}
    {Q : Unit → (Ptr → Cell) → Prop} (hxc : x ∈ cs) (hyc : y ∈ cs) (hBc : (V y).kid d = .null ∨ (V y).kid d ∈ cs)
    (hxy : x ≠ y) (xB : x ≠ (V y).kid d) (yB : y ≠ (V y).kid d) (ux : u ≠ x) (uy : u ≠ y) (uB : u ≠ (V y).kid d)
    (hu : (V x).up = u) (hk : (V x).kid d.other = y)
    (rep : ∀ V3 : Ptr → Cell, (∀ z, z ≠ x → z ≠ y → z ≠ (V y).kid d → V3 z = V z) → (V3 x).up = u →
      Runs cs V3 (StdTree.replace d x y hdr s) fun _ V4 => Swap V3 V4 hdr u x y ∧ R V4)
    (q : ∀ V4 W : Ptr → Cell, R V4 → (∀ z, z ≠ x → z ≠ y → W z = V4 z) → Turned V W hdr u x y d → Q () W) :
    Runs cs V (StdTree.rotate d x hdr s) Q := by
  generalize hB : (V y).kid d = B at hBc xB yB uB rep
  rw [rotate_eq]
  step .child hxc
  rw [hk]
  step .child hyc
  rw [hB]
  step .setChild hxc
  step .child hyc
  rw [put_other hxy.symm, hB]
  refine .bind (.link hBc fun V2 l1 l2 => ?_)
  have f1 : V2 x = { V x with kid := fun e => if e = d.other then B else (V x).kid e } := by rw [l2 x xB, put_self]
  have f2 : V2 y = V y := by rw [l2 y yB, put_other hxy.symm]
  have f3 : B ≠ .null → V2 B = { V B with up := x } := fun h => by rw [l1 h, put_other xB.symm]
  have f4 : ∀ z, z ≠ x → z ≠ B → V2 z = V z := fun z h1 h2 => by rw [l2 z h2, put_other h1]
  clear l1 l2
  step .parent hxc
  have e1 : (V2 x).up = u := by rw [f1]; exact hu
  rw [e1]
  step .setParent hyc
  have g1 := put_other (V := V2) (c := { V2 y with up := u }) hxy
  have g2 := put_self V2 y { V2 y with up := u }
  have g3 := put_other (V := V2) (c := { V2 y with up := u }) yB.symm
  have g4 : ∀ z, z ≠ y → put' V2 y { V2 y with up := u } z = V2 z := fun z hz => put_other hz
  generalize put' V2 y { V2 y with up := u } = V3 at g1 g2 g3 g4 ⊢
  rw [f1] at g1
  rw [f2] at g2
  refine .bind ((rep V3 (fun z h1 h2 h3 => by rw [g4 z h2, f4 z h1 h3]) (by rw [g1]; exact hu)).mono fun _ V4 o => ?_)
  obtain ⟨sw, r4⟩ := o
  try dsimp only
  have k1 : V4 x = V3 x := sw.other x ux.symm
  have k2 : V4 y = V3 y := sw.other y uy.symm
  have k3 : V4 B = V3 B := sw.other B uB.symm
  have k4 : V3 u = V u := by rw [g4 u uy, f4 u ux uB]
  step .setChild hyc
  refine .setParent hxc (q V4 _ r4 (fun z h1 h2 => by rw [put_other h1, put_other h2]) ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩)
  · intro z h1 h2 h3 h4
    rw [hB] at h3
    rw [put_other h1, put_other h2, sw.other z h4, g4 z h2, f4 z h1 h3]
  · simp only [put_other hxy.symm, put_self, k2, g2]
  · simp only [put_other hxy, put_self, k1, g1, hB]
  · intro h0
    rw [hB] at h0 ⊢
    simp only [put_other xB.symm, put_other yB.symm, k3, g3, f3 h0]
  · simp only [put_other ux, put_other uy, sw.dark, k4]
  · intro e
    simp only [put_other ux, put_other uy, (sw.top e).2, k4]
  · intro e
    have n := sw.node e
    rw [k4] at n
    simp only [put_other ux, put_other uy]
    exact n

theorem Runs.rotate {hdr : Ptr} {cs : List Ptr} {all pre post bs : List Nat} {V : Ptr → Cell} {u x y : Ptr} {a b h hb : Nat}
    {pd cb : Bool} (E : Env hdr cs all) (t : Ctx V hdr u x pre post h pd) (hx : x = start a) (hy : y = start b)
    (hu : (V x).up = u) {d : Side} (hk : (V x).kid d.other = y) (tb : T V y ((V y).kid d) bs hb cb)
    (hd : (a :: b :: (bs ++ (pre ++ post))).Nodup) (hall : ∀ z ∈ a :: b :: (bs ++ (pre ++ post)), z ∈ all) (s : Site)
    {Q : Unit → (Ptr → Cell) → Prop}
    (q : ∀ W, Ctx W hdr u y pre post h pd → Turned V W hdr u x y d → Q () W) : Runs cs V (StdTree.rotate d x hdr s) Q := by
  have hp := hd
  simp only [List.nodup_cons, List.mem_cons, List.mem_append, not_or] at hp
  obtain ⟨⟨hab, habs, hapre, hapost⟩, ⟨hbbs, hbpre, hbpost⟩, hrest⟩ := hp
  have hrest' := List.nodup_append.1 hrest
  have ha : a ∉ pre ++ post := by simp [hapre, hapost]
  have hb' : b ∉ pre ++ post := by simp [hbpre, hbpost]
  have hallc : ∀ z ∈ pre ++ post, z ∈ all := fun z hz =>
    hall z (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_append_right _ hz)))
  have hallb : ∀ z ∈ bs, z ∈ all := fun z hz =>
    hall z (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_append_left _ hz)))
  have hxc : x ∈ cs := hx ▸ E.node a (hall a (by simp))
  have hyc : y ∈ cs := hy ▸ E.node b (hall b (by simp))
  have huc := t.up_in E hallc
  have hxy : x ≠ y := fun e => hab (start_inj (hx.symm.trans (e.trans hy)))
  generalize hB : (V y).kid d = B at tb
  have rB := tb.root
  have hBc : B = .null ∨ B ∈ cs := rB.imp id fun ⟨z, hz, e⟩ => e ▸ E.node z (hallb z hz)
  have xB : x ≠ B := by
    rcases rB with e | ⟨z, hz, e⟩
    · rw [hx, e]; exact start_ne a
    · rw [hx, e]; exact fun e => habs (start_inj e ▸ hz)
  have yB : y ≠ B := by
    rcases rB with e | ⟨z, hz, e⟩
    · rw [hy, e]; exact start_ne b
    · rw [hy, e]; exact fun e => hbbs (start_inj e ▸ hz)
  have ux : u ≠ x := by
    rcases t.up_mem with e | ⟨z, hz, e⟩
    · rw [e, hx]; exact E.own a
    · rw [e, hx]; exact fun e => ha (start_inj e ▸ hz)
  have uy : u ≠ y := by
    rcases t.up_mem with e | ⟨z, hz, e⟩
    · rw [e, hy]; exact E.own b
    · rw [e, hy]; exact fun e => hb' (start_inj e ▸ hz)
  have uB : u ≠ B := by
    rcases t.up_mem with e | ⟨z, hz, e⟩ <;> rcases rB with e' | ⟨w, hw, e'⟩
    · rw [e, e']; exact E.real
    · rw [e, e']; exact E.own w
    · rw [e, e']; exact start_ne z
    · rw [e, e']; exact fun e => hrest'.2.2 w hw z hz (start_inj e).symm
  have hdx : hdr ≠ x := hx ▸ E.own a
  have hdy : hdr ≠ y := hy ▸ E.own b
  have hdB : hdr ≠ B := by
    rcases rB with e | ⟨z, _, e⟩
    · rw [e]; exact E.real
    · rw [e]; exact E.own z
  have zx : ∀ z ∈ pre ++ post, start z ≠ x := fun z hz e => ha (start_inj (e.trans hx) ▸ hz)
  have zy : ∀ z ∈ pre ++ post, start z ≠ y := fun z hz e => hb' (start_inj (e.trans hy) ▸ hz)
  have zB : ∀ z ∈ pre ++ post, start z ≠ B := by
    intro z hz
    rcases rB with e | ⟨w, hw, e⟩
    · rw [e]; exact start_ne z
    · rw [e]; exact fun e => hrest'.2.2 w hw z hz (start_inj e).symm
  subst hB
  refine .turn (R := fun V4 => Ctx V4 hdr u y pre post h pd) hxc hyc hBc hxy xB yB ux uy uB hu hk (fun V3 h1 h2 => ?_)
    fun V4 W t4 same tu =>
      q W (t4.same (fun z hz => same _ (zx z hz) (zy z hz)) (by rw [same _ hdx hdy])) tu
  exact .replace E (t.same (fun z hz => h1 _ (zx z hz) (zy z hz) (zB z hz)) (by rw [h1 _ hdx hdy hdB])) hx hxc ha hallc
    hrest'.2.1 h2 d s fun W t4 sw => ⟨sw, t4⟩

end CxxMaps
