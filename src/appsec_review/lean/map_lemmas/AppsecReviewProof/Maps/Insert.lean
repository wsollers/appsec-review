import AppsecReviewProof.Maps.Recolor
/-! `_Rb_tree_insert_and_rebalance` turns the tree of a map into one with the new node at its place. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)
open Rules

/-! ### The tree in memory and as cells -/

/-- What the members at `x` hold. -/
def look (m : Mem) (x : Ptr) : Cell :=
  ⟨number m (moved x 0) 4 == some 1, (pointer m (moved x 8)).getD .null, fun d => (pointer m (moved x d.offset)).getD .null⟩

theorem Holds.look {m : Mem} {x : Ptr} {c : Cell} (h : Holds m x c) : look m x = c := by
  obtain ⟨_, h0, h1, h2⟩ := h
  cases c with
  | mk dark up kid =>
    simp only at h0 h1 h2
    have hk : (fun d : Side => (pointer m (moved x d.offset)).getD .null) = kid := funext fun d => by rw [h2]; rfl
    unfold CxxMaps.look
    rw [h0, h1, hk]
    cases dark <;> rfl

/-- `b` is live memory for a node of `size` bytes. -/
def Plot (m : Mem) (size b : Nat) : Prop :=
  ∃ x, m.dyn[b]? = some x ∧ x.live = true ∧ x.kind = .new ∧ x.align = 16 ∧ x.data.size = size

theorem Plot.room {m : Mem} {size b : Nat} (h : Plot m size b) (hs : 32 ≤ size) : room m (start b) 32 8 = true := by
  obtain ⟨x, hx, hl, hk, ha, hz⟩ := h
  have : (32 : Int) ≤ x.data.size := by omega
  simp [CxxObjects.room, writable, readable, aligned, object, start, Mem.block?, hx, hl, hk, ha, Kind.writable, this]

theorem Plot.same {P : BlockId → Int → Prop} {m m' : Mem} {size b : Nat} {j : Int} (h : Plot m size b)
    (s : CxxProof.Same P m m') (hp : P (.dyn b) j) : Plot m' size b := by
  obtain ⟨x, hx, hl, hk, ha, hz⟩ := h
  obtain ⟨x', hx', e, hz'⟩ := s.block (.dyn b) j x hp hx
  exact ⟨x', hx', (congrArg Block.live e).trans hl, (congrArg Block.kind e).trans hk, (congrArg Block.align e).trans ha,
    hz'.trans hz⟩

theorem node_holds {m : Mem} {size b c : Nat} {u l r : Ptr} (hs : 32 ≤ size) (h : node m size b = some (c, u, l, r)) :
    Holds m (start b) ⟨c == 1, u, kids l r⟩ ∧ c ≤ 1 := by
  have plot : Plot m size b := node_live h
  unfold node at h
  split at h
  · rename_i x' c' u' l' r' hx' h0 h1 h2 h3
    split at h
    · rename_i hc
      have hc := hc.2.2.2.2
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl⟩ := h
      refine ⟨⟨plot.room hs, ?_, h1, fun d => ?_⟩, hc⟩
      · show number m (start b) 4 = _
        rw [h0]
        rcases (by omega : c' = 0 ∨ c' = 1) with rfl | rfl <;> rfl
      · cases d
        · exact h2
        · exact h3
    · cases h
  · cases h

theorem holds_node {m : Mem} {size b : Nat} {c : Cell} (h : Holds m (start b) c) (p : Plot m size b) :
    node m size b = some (c.dark.toNat, c.up, c.kid .left, c.kid .right) := by
  obtain ⟨x, hx, hl, hk, ha, hz⟩ := p
  have h0 : number m (start b) 4 = some c.dark.toNat := h.dark
  have h1 : pointer m (.loc (.dyn b) 8) = some c.up := h.up
  have h2 : pointer m (.loc (.dyn b) 16) = some (c.kid .left) := h.kid .left
  have h3 : pointer m (.loc (.dyn b) 24) = some (c.kid .right) := h.kid .right
  have h4 : c.dark.toNat ≤ 1 := by cases c.dark <;> decide
  unfold node
  rw [hx, h0, h1, h2, h3]
  simp [hl, hk, ha, hz, h4]

theorem below_tree {m : Mem} {size : Nat} (hs : 32 ≤ size) : ∀ {f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat},
    below m size f up x = some (ns, k, c) → T (look m) up x ns k (c == 1) := by
  intro f
  induction f with
  | zero =>
    intro up x ns k c h
    rcases below_cases h with ⟨rfl, rfl, rfl, rfl⟩ | ⟨_, _, _, _, _, _, _, _, _, hg, _⟩
    · exact .nil
    · cases hg
  | succ f ih =>
    intro up x ns k c h
    rcases below_cases h with ⟨rfl, rfl, rfl, rfl⟩ | ⟨g, b, l, r, ls, rs, kl, lc, rc, hg, rfl, hn, hl, hr, rfl, rfl, hc⟩
    · exact .nil
    · cases hg
      obtain ⟨hh, h1⟩ := node_holds hs hn
      have e := hh.look
      refine .node rfl (by rw [e]) (by rw [e]) (by rw [e]; exact ih hl) (by rw [e]; exact ih hr) (by simpa using hc) rfl ?_
      rcases (by omega : c = 0 ∨ c = 1) with rfl | rfl <;> rfl

theorem tree_below {m : Mem} {size : Nat} {V : Ptr → Cell} {up x : Ptr} {ns : List Nat} {k : Nat} {c : Bool}
    (t : T V up x ns k c) (h : ∀ b ∈ ns, node m size b =
      some ((V (start b)).dark.toNat, (V (start b)).up, (V (start b)).kid .left, (V (start b)).kid .right)) :
    ∀ f, ns.length ≤ f → below m size f up x = some (ns, k, c.toNat) := by
  induction t with
  | nil =>
    intro f _
    cases f <;> rfl
  | @node up x b h' k ls rs ns c c1 c2 hx hu hc hl hr hb hn hk il ir =>
    subst hn hk
    intro f hf
    simp only [List.length_append, List.length_cons] at hf
    obtain ⟨g, rfl⟩ : ∃ g, f = g + 1 := ⟨f - 1, by omega⟩
    have il' := il (fun b hb => h b (by simp [hb])) g (by omega)
    have ir' := ir (fun b hb => h b (by simp [hb])) g (by omega)
    have hn := h b (by simp)
    rw [← hx, hu, hc] at hn
    generalize (V x).kid .left = l at hn il'
    generalize (V x).kid .right = r at hn ir'
    subst hx
    simp only [start] at il' ir'
    simp [below, start, hn, il', ir']
    exact fun e => hb.resolve_left (by simp [e])

/-- What a valid map needs besides the right count. -/
structure Tree (m : Mem) (size : Nat) (p : Ptr) (ns : List Nat) : Prop where
  red : number m (moved p 8) 4 = some 0
  root : ∃ root k, pointer m (moved p 16) = some root ∧
    below m (nodeSize size) m.dyn.size (moved p 8) root = some (ns, k, 1)
  first : pointer m (moved p 24) = some (startOr (moved p 8) ns.head?)
  last : pointer m (moved p 32) = some (startOr (moved p 8) ns.getLast?)
  space : room m p 48 8 = true
  once : ns.Nodup
  own : Owns.has ⟨ns, []⟩ p = false

theorem nodes_iff {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} :
    nodes m size p = some ns ↔ Tree m size p ns ∧ number m (moved p 40) 8 = some ns.length := by
  constructor
  · intro h
    obtain ⟨root, k, e0, e1, e2, e3, e4, hb, hr, hd, ho⟩ := nodes_parts h
    exact ⟨⟨e0, ⟨root, k, e1, hb⟩, e2, e3, hr, hd, ho⟩, e4⟩
  · rintro ⟨⟨e0, ⟨root, k, e1, hb⟩, e2, e3, hr, hd, ho⟩, e4⟩
    unfold nodes
    rw [e0, e1, e2, e3, e4]
    simp [hb, hr, hd, ho]

/-- The same in terms of cells. -/
structure Rooted (V : Ptr → Cell) (hdr : Ptr) (ns : List Nat) : Prop where
  tree : ∃ k, T V hdr (V hdr).up ns k true
  first : (V hdr).kid .left = startOr hdr ns.head?
  last : (V hdr).kid .right = startOr hdr ns.getLast?
  dark : (V hdr).dark = false

/-! ### The operation -/

/-- What `insertAndRebalance` does once the new node has its first members. -/
def attach (left : Bool) (x q hdr : Ptr) (s : Site) : M Unit :=
  if left = true then
    StdTree.setChild .left q x s >>= fun _ => ptrEq q hdr s >>= fun e =>
      if e = true then
        StdTree.setParent hdr x s >>= fun _ => StdTree.setChild .right hdr x s >>= fun _ => StdTree.recolor x hdr s
      else StdTree.child .left hdr s >>= fun f => ptrEq q f s >>= fun e =>
        if e = true then StdTree.setChild .left hdr x s >>= fun _ => StdTree.recolor x hdr s else StdTree.recolor x hdr s
  else
    StdTree.setChild .right q x s >>= fun _ => StdTree.child .right hdr s >>= fun f => ptrEq q f s >>= fun e =>
      if e = true then StdTree.setChild .right hdr x s >>= fun _ => StdTree.recolor x hdr s else StdTree.recolor x hdr s

theorem insert_eq (left : Bool) (x q hdr : Ptr) (s : Site) : StdTree.insertAndRebalance left x q hdr s =
    (StdTree.setParent x q s >>= fun _ => StdTree.setChild .left x .null s >>= fun _ =>
      StdTree.setChild .right x .null s >>= fun _ => StdTree.setColor x StdTree.red s >>= fun _ => attach left x q hdr s) := by
  unfold StdTree.insertAndRebalance
  refine bind_congr fun _ => bind_congr fun _ => bind_congr fun _ => bind_congr fun _ => ?_
  unfold attach
  cases left
  · refine bind_congr fun _ => bind_congr fun _ => bind_congr fun e => ?_
    cases e <;> rfl
  · refine bind_congr fun _ => bind_congr fun e => ?_
    cases e
    · refine bind_congr fun _ => bind_congr fun e => ?_
      cases e <;> rfl
    · rfl

/-! ### The order -/

theorem once_split {a : Nat} : ∀ {l l' r r' : List Nat}, (l ++ a :: r).Nodup → l ++ a :: r = l' ++ a :: r' → l = l' ∧ r = r'
  | [], [], _, _, _, e => ⟨rfl, (List.cons.inj e).2⟩
  | [], b :: l', r, r', h, e => by
    obtain ⟨rfl, rfl⟩ := List.cons.inj e
    exact absurd h (by simp)
  | b :: l, [], r, r', h, e => by
    obtain ⟨rfl, _⟩ := List.cons.inj e
    exact absurd h (by simp)
  | b :: l, c :: l', r, r', h, e => by
    obtain ⟨rfl, e'⟩ := List.cons.inj e
    obtain ⟨rfl, rfl⟩ := once_split (List.nodup_cons.1 h).2 e'
    exact ⟨rfl, rfl⟩

/-- The first and the last node after `b` was put next to `a`. -/
theorem ends {hdr : Ptr} (d : Side) {pre post : List Nat} {a b : Nat} {K K' : Side → Ptr} (hd : (pre ++ a :: post).Nodup)
    (h1 : K .left = startOr hdr (pre ++ a :: post).head?) (h2 : K .right = startOr hdr (pre ++ a :: post).getLast?)
    (hk : ∀ e, K' e = if e = d ∧ start a = K d then start b else K e) :
    K' .left = startOr hdr (pre ++ seq d [b] a [] ++ post).head? ∧
      K' .right = startOr hdr (pre ++ seq d [b] a [] ++ post).getLast? := by
  have hl : (pre ++ a :: post).getLast? = some (post.getLast?.getD a) := by
    simp [List.getLast?_append, List.getLast?_cons]
  have k1 := hk .left
  have k2 := hk .right
  cases d with
  | left =>
    rw [ite_eq_right fun h => nomatch h.1] at k2
    refine ⟨?_, ?_⟩
    · rw [k1, h1]
      cases pre with
      | nil => simp [seq, startOr]
      | cons c pre =>
        have : a ≠ c := by
          rintro rfl
          simp at hd
        simp [seq, startOr, start, this]
    · rw [k2, h2, hl]
      simp [seq, List.getLast?_append, List.getLast?_cons]
  | right =>
    rw [ite_eq_right fun h => nomatch h.1] at k1
    refine ⟨?_, ?_⟩
    · rw [k1, h1]
      cases pre <;> simp [seq]
    · have hl' : (pre ++ seq .right [b] a [] ++ post).getLast? = some (post.getLast?.getD b) := by
        simp [seq, List.getLast?_append, List.getLast?_cons]
      rw [k2, h2, hl, hl']
      cases hz : post.getLast? with
      | none => simp [startOr]
      | some z =>
        have : a ≠ z := by
          rintro rfl
          have := List.mem_of_getLast? hz
          simp [List.nodup_append, this] at hd
        simp [startOr, start, this]

/-! ### The new node below its parent -/

section
variable {V : Ptr → Cell} {hdr : Ptr} {cs : List Ptr}

/-- `b` becomes the missing child of `a` on side `d`: the header is updated if `a` was the last node on that side, and
the colours are restored. -/
theorem Runs.hang (d : Side) {pre post : List Nat} {a b : Nat} {s : Site}
    (E : Env hdr cs (pre ++ seq d [b] a [] ++ post)) (sh : Rooted V hdr (pre ++ a :: post))
    (hv : V (start b) = ⟨false, start a, fun _ => .null⟩) (hk : (V (start a)).kid d = .null) :
    Runs cs (put' V (start a) { V (start a) with kid := fun e => if e = d then start b else (V (start a)).kid e })
      (StdTree.child d hdr s >>= fun f => ptrEq (start a) f s >>= fun e =>
        if e = true then StdTree.setChild d hdr (start b) s >>= fun _ => StdTree.recolor (start b) hdr s
        else StdTree.recolor (start b) hdr s)
      fun _ W => Rooted W hdr (pre ++ seq d [b] a [] ++ post) := by
  obtain ⟨⟨k, tree⟩, first, last, dark⟩ := sh
  have perm : List.Perm (pre ++ seq d [b] a [] ++ post) (b :: (pre ++ a :: post)) := List.perm_iff_count.2 fun z => by
    cases d <;> simp only [seq, List.count_append, List.count_cons, List.count_nil] <;> omega
  have hd := perm.nodup_iff.1 E.once
  have hb : b ∉ pre ++ a :: post := (List.nodup_cons.1 hd).1
  have hd' := (List.nodup_cons.1 hd).2
  have old : ∀ z ∈ pre ++ a :: post, start z ∈ cs := fun z hz => E.node z (perm.mem_iff.2 (List.mem_cons_of_mem _ hz))
  have ma : a ∈ pre ++ a :: post := List.mem_append_right _ (List.mem_cons_self ..)
  have ab : start b ≠ start a := fun e => hb (start_inj e ▸ ma)
  have kin : ∀ e, (V hdr).kid e ∈ cs := by
    intro e
    cases e
    · rw [first]
      cases h : (pre ++ a :: post).head? with
      | none => exact E.header
      | some z => exact old z (List.mem_of_head? h)
    · rw [last]
      cases h : (pre ++ a :: post).getLast? with
      | none => exact E.header
      | some z => exact old z (List.mem_of_getLast? h)
  obtain ⟨v, ns', pre', post', h', c', pd', t', ctx', hp', o⟩ := locate tree ma (.top rfl rfl rfl rfl rfl) (.inl rfl)
  obtain ⟨a', ks, os, h, c1, c2, e', hu, hc, t1, t2, hb', rfl, rfl⟩ := t'.inv (start_ne a) d
  cases start_inj e'
  obtain ⟨rfl, rfl, rfl⟩ := t1.empty hk
  simp only [List.nil_append, List.append_nil] at o
  have once : (a :: (os ++ (pre' ++ post'))).Nodup := by
    refine (List.Perm.nodup_iff (List.perm_iff_count.2 fun z => ?_)).1 (o ▸ hd')
    cases d <;> simp only [seq, List.count_append, List.count_cons, List.count_nil] <;> omega
  have fa := (List.nodup_cons.1 once).1
  have list : before d pre' os a ++ [b] ++ behind d a os post' = pre ++ seq d [b] a [] ++ post := by
    rw [order]
    cases d with
    | left =>
      obtain ⟨rfl, rfl⟩ := once_split (l' := pre') (r' := os ++ post') hd' (by simpa [seq] using o.symm)
      simp [seq]
    | right =>
      obtain ⟨rfl, rfl⟩ := once_split (l' := pre' ++ os) (r' := post') hd' (by simpa [seq] using o.symm)
      simp [seq]
  generalize hW : put' V (start a) { V (start a) with kid := fun e => if e = d then start b else (V (start a)).kid e } = W
  have wa : W (start a) = { V (start a) with kid := fun e => if e = d then start b else (V (start a)).kid e } := by
    rw [← hW, put_self]
  have wo : ∀ z, z ≠ start a → W z = V z := fun z h => by rw [← hW, put_other h]
  have wb : W (start b) = ⟨false, start a, fun _ => .null⟩ := (wo _ ab).trans hv
  have wh : W hdr = V hdr := wo _ (E.own a)
  have tb : T W (start a) (start b) [b] 0 false :=
    .node (h := 0) (ls := []) (rs := []) (c1 := true) (c2 := true) rfl (by rw [wb]) (by rw [wb]) (by rw [wb]; exact .nil)
      (by rw [wb]; exact .nil) (.inr ⟨rfl, rfl⟩) rfl rfl
  have ctx : Ctx W hdr (start a) (start b) (before d pre' os a) (behind d a os post') 0 c' := by
    refine .down d (g := v) (c := c') (ss := os) (sc := c2) (pd := pd') rfl (by rw [wa]; exact hu) (by rw [wa]; exact hc)
      (by rw [wa]; exact ite_eq_left rfl) ?_ ?_ rfl (ctx'.same (fun z hz => wo _ fun e => ?_) (by rw [wh])) rfl rfl
    · rw [wa]
      show T W (start a) (if d.other = d then start b else (V (start a)).kid d.other) os 0 c2
      rw [ite_eq_right (other_ne d)]
      exact t2.same fun z hz => wo _ fun e => fa (List.mem_append_left _ (start_inj e ▸ hz))
    · rcases hb' with e | e
      · exact .inl e
      · exact hp'.imp id fun e' => ⟨e.2, e'⟩
    · exact fa (List.mem_append_right _ (start_inj e ▸ hz))
  have fin : ∀ V' : Ptr → Cell, (∀ z, z ≠ hdr → V' z = W z) → (V' hdr).up = (V hdr).up → (V' hdr).dark = (V hdr).dark →
      (∀ e, (V' hdr).kid e = if e = d ∧ start a = (V hdr).kid d then start b else (V hdr).kid e) →
      Runs cs V' (StdTree.recolor (start b) hdr s) fun _ W' => Rooted W' hdr (pre ++ seq d [b] a [] ++ post) := by
    intro V' h0 h1 h2 h3
    have hn : ∀ z, V' (start z) = W (start z) := fun z => h0 _ (E.own z).symm
    refine (Runs.recolor E rfl (tb.same fun z _ => hn z) (ctx.same (fun z _ => hn z) (by rw [h1, wh])) list).mono fun _ W' f => ?_
    obtain ⟨g1, g2⟩ := ends d hd' first last h3
    exact ⟨f.tree, by rw [f.kid]; exact g1, by rw [f.kid]; exact g2, by rw [f.dark, h2]; exact dark⟩
  step .child E.header
  step .eq (.inr (old a ma)) (.inr (by rw [wh]; exact kin d))
  rw [wh]
  by_cases e : start a = (V hdr).kid d
  · rw [ite_eq_left (decide_eq_true e)]
    step .setChild E.header
    refine fin _ (fun z h => put_other h) (by rw [put_self, wh]) (by rw [put_self, wh]) fun e' => ?_
    rw [put_self, wh]
    show (if e' = d then start b else (V hdr).kid e') = _
    by_cases e2 : e' = d
    · rw [ite_eq_left e2, ite_eq_left ⟨e2, e⟩]
    · rw [ite_eq_right e2, ite_eq_right fun h => e2 h.1]
  · rw [ite_eq_right fun h => e (of_decide_eq_true h)]
    exact fin W (fun _ _ => rfl) (by rw [wh]) (by rw [wh]) fun e' => by rw [wh, ite_eq_right fun h => e h.2]
end

/-- The place for a new node: as the missing right child of the last node before it, as the missing left child of the
first node behind it, or as the root of an empty map. -/
def Spot (kid : Ptr → Side → Ptr) (hdr : Ptr) (left : Bool) (l1 l2 : List Nat) (q : Ptr) : Prop :=
  (left = false ∧ ∃ pre a, l1 = pre ++ [a] ∧ q = start a ∧ kid q .right = .null) ∨
  (left = true ∧ ∃ a post, l2 = a :: post ∧ q = start a ∧ kid q .left = .null) ∨ (left = true ∧ l1 = [] ∧ l2 = [] ∧ q = hdr)

theorem T.one {W : Ptr → Cell} {u : Ptr} {b : Nat} (h : W (start b) = ⟨false, u, fun _ => .null⟩) : T W u (start b) [b] 0 false :=
  .node (h := 0) (ls := []) (rs := []) (c1 := true) (c2 := true) rfl (by rw [h]) (by rw [h]) (by rw [h]; exact .nil)
    (by rw [h]; exact .nil) (.inr ⟨rfl, rfl⟩) rfl rfl

theorem Runs.attach {V : Ptr → Cell} {hdr q : Ptr} {cs : List Ptr} {left : Bool} {l1 l2 : List Nat} {b : Nat} {s : Site}
    (E : Env hdr cs (l1 ++ b :: l2)) (sh : Rooted V hdr (l1 ++ l2)) (hv : V (start b) = ⟨false, q, fun _ => .null⟩)
    (slot : CxxMaps.Spot (fun x => (V x).kid) hdr left l1 l2 q) :
    Runs cs V (CxxMaps.attach left (start b) q hdr s) fun _ W => Rooted W hdr (l1 ++ b :: l2) := by
  have hbc : start b ∈ cs := E.node b (by simp)
  rcases slot with ⟨rfl, pre, a, rfl, rfl, hk⟩ | ⟨rfl, a, post, rfl, rfl, hk⟩ | ⟨rfl, rfl, rfl, hq⟩
  · have e : pre ++ [a] ++ b :: l2 = pre ++ seq .right [b] a [] ++ l2 := by simp [seq]
    have e' : pre ++ [a] ++ l2 = pre ++ a :: l2 := by simp
    rw [e] at E ⊢
    rw [e'] at sh
    have hac : start a ∈ cs := E.node a (by simp [seq])
    unfold CxxMaps.attach
    simp only [↓reduceIte, Bool.false_eq_true]
    step .setChild hac
    exact .hang .right E sh hv hk
  · have e : l1 ++ b :: a :: post = l1 ++ seq .left [b] a [] ++ post := by simp [seq]
    rw [e] at E ⊢
    have hac : start a ∈ cs := E.node a (by simp [seq])
    unfold CxxMaps.attach
    simp only [↓reduceIte]
    step .setChild hac
    step .eq (.inr hac) (.inr E.header)
    rw [ite_eq_right fun h => E.own a (of_decide_eq_true h).symm]
    exact .hang .left E sh hv hk
  · rw [hq] at hv ⊢
    have hb : start b ≠ hdr := (E.own b).symm
    unfold CxxMaps.attach
    simp only [↓reduceIte]
    step .setChild E.header
    step .eq (.inr E.header) (.inr E.header)
    rw [ite_eq_left (decide_eq_true rfl)]
    step .setParent E.header
    step .setChild E.header
    refine (Runs.recolor E rfl (h := 0) (c := false) (pre := []) (post := []) (ns := [b])
      (T.one (by rw [put_other hb, put_other hb, put_other hb]; exact hv)) (.top rfl (by simp only [put_self]) rfl rfl rfl)
      rfl).mono fun _ W f => ⟨f.tree, ?_, ?_, ?_⟩
    · rw [f.kid]
      simp only [put_self]
      rfl
    · rw [f.kid]
      simp only [put_self]
      rfl
    · rw [f.dark]
      simp only [put_self]
      exact sh.dark

/-! ### In memory -/

theorem short : ∀ (n : Nat) (l : List Nat), l.Nodup → (∀ x ∈ l, x < n) → l.length ≤ n
  | 0, [], _, _ => Nat.le_refl _
  | 0, x :: _, _, h => absurd (h x (List.mem_cons_self ..)) (Nat.not_lt_zero _)
  | n + 1, l, hd, h => by
    have ih := short n (l.erase n) (hd.erase n) fun x hx => by
      have h1 := hd.mem_erase_iff.1 hx
      have h2 := h x h1.2
      have h3 := h1.1
      omega
    by_cases hn : n ∈ l
    · rw [List.length_erase_of_mem hn] at ih
      omega
    · rw [List.erase_of_not_mem hn] at ih
      omega

/-- Whether an object can be at `p` does not depend on what the bytes hold. -/
theorem room_shape {P : BlockId → Int → Prop} {m m' : Mem} {p : Ptr} {n k : Int} (s : CxxProof.Same P m m')
    (hp : ∀ b i, p = .loc b i → ∃ j, P b j) (h : room m p n k = true) : room m' p n k = true := by
  cases p with
  | null => simp [room, writable, readable, object] at h
  | loc b i =>
    cases hx : m.block? b with
    | none => simp [room, writable, readable, object, hx] at h
    | some x =>
      obtain ⟨j, hj⟩ := hp b i rfl
      obtain ⟨x', hx', e, hz⟩ := s.block b j x hj hx
      have e1 : x'.live = x.live := (congrArg Block.live e :)
      have e2 : x'.kind = x.kind := (congrArg Block.kind e :)
      have e3 : x'.align = x.align := (congrArg Block.align e :)
      cases hl : x.live with
      | false => simp [room, writable, readable, object, hx, hl] at h
      | true => simpa [room, writable, readable, aligned, object, hx, hx', e1, e2, e3, hz, hl] using h

/-- The links in the header of a map. -/
theorem header_room {m : Mem} {p : Ptr} (h : room m p 48 8 = true) : room m (moved p 8) 32 8 = true := by
  simp only [room, Bool.and_eq_true] at h ⊢
  refine ⟨?_, aligned_moved h.2 (by decide)⟩
  have h := h.1
  cases p with
  | null => simp [writable, readable, object] at h
  | loc b i =>
    cases hx : m.block? b with
    | none => simp [writable, readable, object, hx] at h
    | some x =>
      cases hl : x.live with
      | false => simp [writable, readable, object, hx, hl] at h
      | true =>
        simp only [writable, readable, object, moved, hx, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h ⊢
        exact ⟨⟨⟨by omega, by omega⟩, by omega⟩, h.2⟩

theorem Tree.cells {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (t : Tree m size p ns) : ∃ root k,
    Holds m (moved p 8) ⟨false, root, kids (startOr (moved p 8) ns.head?) (startOr (moved p 8) ns.getLast?)⟩ ∧
      T (look m) (moved p 8) root ns k true := by
  obtain ⟨red, ⟨root, k, hr, hb⟩, first, last, space, once, own⟩ := t
  refine ⟨root, k, ⟨header_room space, ?_, ?_, fun d => ?_⟩, below_tree (by unfold nodeSize; omega) hb⟩
  · rw [moved_moved]
    exact red
  · rw [moved_moved]
    exact hr
  · rw [moved_moved]
    cases d
    · exact first
    · exact last

/-- `Spot` in memory. -/
def Slot (m : Mem) (hdr : Ptr) (left : Bool) (l1 l2 : List Nat) (q : Ptr) : Prop :=
  (left = false ∧ ∃ pre a, l1 = pre ++ [a] ∧ q = start a ∧ pointer m (moved q 24) = some .null) ∨
  (left = true ∧ ∃ a post, l2 = a :: post ∧ q = start a ∧ pointer m (moved q 16) = some .null) ∨
  (left = true ∧ l1 = [] ∧ l2 = [] ∧ q = hdr)

theorem apart_block {ns : List Nat} {p : Ptr} (h : Owns.has ⟨ns, []⟩ p = false) {n : Nat} (hn : n ∈ ns) {c : BlockId} {i : Int}
    (hp : p = .loc c i) : c ≠ .dyn n := by
  rintro rfl
  subst hp
  simp [Owns.has, hn] at h

/-- `_Rb_tree_insert_and_rebalance` puts the node in block `b` between the nodes `l1` and `l2` of a valid map. Only the count
is still to be raised, which is what the caller does. -/
theorem insert_ok {m : Mem} {size : Nat} {p q : Ptr} {left : Bool} {l1 l2 : List Nat} {b : Nat} (t : Tree m size p (l1 ++ l2))
    (plot : Plot m (nodeSize size) b) (new : b ∉ l1 ++ l2) (own : Owns.has ⟨[b], []⟩ p = false)
    (slot : Slot m (moved p 8) left l1 l2 q) (s : Site) : ∃ m',
      StdTree.insertAndRebalance left (start b) q (moved p 8) s m = .ok () m' ∧ Tree m' size p (l1 ++ b :: l2) ∧
      (∀ n, number m (moved p 40) 8 = some n → number m' (moved p 40) 8 = some n) ∧
      CxxProof.Same (around (moved p 8 :: (l1 ++ b :: l2).map start)) m m' := by
  have hs : 32 ≤ nodeSize size := by unfold nodeSize; omega
  have hr : readable m p 48 = true := by
    have h := t.space
    simp only [room, writable, Bool.and_eq_true] at h
    exact h.1.1
  obtain ⟨b0, i0, x0, hp, _, _, _, hi0, _⟩ := readable_block hr
  have hh : moved p 8 = .loc b0 (i0 + 8) := by rw [hp]; rfl
  have perm : List.Perm (l1 ++ b :: l2) (b :: (l1 ++ l2)) := List.perm_middle
  have olds : ∀ z ∈ l1 ++ l2, z ∈ l1 ++ b :: l2 := fun z hz => perm.mem_iff.2 (List.mem_cons_of_mem _ hz)
  have cases_of : ∀ z ∈ l1 ++ b :: l2, z = b ∨ z ∈ l1 ++ l2 := fun z hz => List.mem_cons.1 (perm.mem_iff.1 hz)
  have off : ∀ z ∈ l1 ++ b :: l2, b0 ≠ .dyn z := fun z hz => (cases_of z hz).elim
    (fun e => apart_block own (by simp [e]) hp) fun h => apart_block t.own h hp
  have E : Env (moved p 8) (moved p 8 :: (l1 ++ b :: l2).map start) (l1 ++ b :: l2) := by
    refine ⟨perm.nodup_iff.2 (List.nodup_cons.2 ⟨new, t.once⟩), ?_, fun z e => ?_, List.mem_cons_self .., fun z hz =>
      List.mem_cons_of_mem _ (List.mem_map_of_mem hz)⟩
    · rw [hh]
      exact fun e => nomatch e
    · rw [hh] at e
      injection e with _ e
      omega
  generalize hcs : moved p 8 :: (l1 ++ b :: l2).map start = cs at E ⊢
  have ofcs : ∀ x ∈ cs, x = moved p 8 ∨ ∃ z ∈ l1 ++ b :: l2, x = start z := fun x hx => by
    rw [← hcs] at hx
    rcases List.mem_cons.1 hx with e | h
    · exact .inl e
    · obtain ⟨z, hz, e⟩ := List.mem_map.1 h
      exact .inr ⟨z, hz, e.symm⟩
  have far : ∀ x ∈ cs, ∀ y ∈ cs, x ≠ y → ∀ c i j, x = .loc c i → y ≠ .loc c j := by
    intro x hx y hy ne c i j ex ey
    rcases ofcs x hx with e1 | ⟨z1, h1, e1⟩ <;> rcases ofcs y hy with e2 | ⟨z2, h2, e2⟩
    · exact ne (e1.trans e2.symm)
    · have a := (hh.symm.trans e1.symm).trans ex
      have b' := e2.symm.trans ey
      injection a with a _
      injection b' with b' _
      exact off z2 h2 (a.trans b'.symm)
    · have a := (hh.symm.trans e2.symm).trans ey
      have b' := e1.symm.trans ex
      injection a with a _
      injection b' with b' _
      exact off z1 h1 (a.trans b'.symm)
    · have a := e1.symm.trans ex
      have b' := e2.symm.trans ey
      injection a with a _
      injection b' with b' _
      have e := a.trans b'.symm
      injection e with e
      exact ne (by rw [e1, e2, e])
  obtain ⟨root, k, head, tree⟩ := t.cells
  obtain ⟨m1, run, hold, same1⟩ := fresh (plot.room hs) q s
  have hbc := E.node b (by simp)
  have vh : put' (look m) (start b) ⟨false, q, fun _ => .null⟩ (moved p 8) = _ := (put_other (E.own b)).trans head.look
  have nodes_at : ∀ z ∈ l1 ++ l2, ∃ c u l r, node m (nodeSize size) z = some (c, u, l, r) := fun z hz => by
    obtain ⟨_, _, _, h⟩ := t.root
    obtain ⟨c, u, l, r, hn, _⟩ := below_links h z hz
    exact ⟨c, u, l, r, hn⟩
  have kept : ∀ x ∈ cs, x ≠ start b → ∀ c i, x = .loc c i → ∀ j, i ≤ j → j < i + 32 → beside (start b) c j :=
    fun x hx ne c i e _ _ _ i' e' => absurd e' (far x hx _ hbc ne c i i' e)
  have sees : Sees m1 cs (put' (look m) (start b) ⟨false, q, fun _ => .null⟩) := by
    refine ⟨fun x hx => ?_, far⟩
    by_cases e : x = start b
    · rw [e, put_self]
      exact hold
    · refine Holds.keep ?_ same1 (kept x hx e)
      rw [put_other e]
      rcases ofcs x hx with e1 | ⟨z, hz, e1⟩
      · rw [e1, head.look]
        exact head
      · have hz := (cases_of z hz).resolve_left fun h => e (by rw [e1, h])
        obtain ⟨_, _, _, _, hn⟩ := nodes_at z hz
        have h := (node_holds hs hn).1
        rw [e1, h.look]
        exact h
  have ne : ∀ z ∈ l1 ++ l2, start z ≠ start b := fun z hz e => new (start_inj e ▸ hz)
  have shape : Rooted (put' (look m) (start b) ⟨false, q, fun _ => .null⟩) (moved p 8) (l1 ++ l2) := by
    refine ⟨⟨k, ?_⟩, by rw [vh]; rfl, by rw [vh]; rfl, by rw [vh]⟩
    rw [vh]
    exact tree.same fun z hz => put_other (ne z hz)
  have spot : Spot (fun x => (put' (look m) (start b) ⟨false, q, fun _ => .null⟩ x).kid) (moved p 8) left l1 l2 q := by
    rcases slot with ⟨hl, pre, a, e1, e2, h⟩ | ⟨hl, a, post, e1, e2, h⟩ | h
    · refine .inl ⟨hl, pre, a, e1, e2, ?_⟩
      show (put' (look m) (start b) _ q).kid .right = .null
      rw [e2] at h ⊢
      rw [put_other (ne a (by simp [e1]))]
      show (pointer m (moved (start a) 24)).getD .null = .null
      rw [h]
      rfl
    · refine .inr (.inl ⟨hl, a, post, e1, e2, ?_⟩)
      show (put' (look m) (start b) _ q).kid .left = .null
      rw [e2] at h ⊢
      rw [put_other (ne a (by simp [e1]))]
      show (pointer m (moved (start a) 16)).getD .null = .null
      rw [h]
      rfl
    · exact .inr (.inr h)
  obtain ⟨_, m2, W, e2, sees2, same2, done⟩ := Runs.attach (s := s) E shape (put_self ..) spot m1 sees
  have same : CxxProof.Same (around cs) m m2 :=
    (same1.mono fun _ _ _ h => h _ hbc).trans same2 (fun _ _ _ h => h) fun _ _ _ h => h
  have before_all : ∀ c, around cs c (-1) := by
    intro c x hx i e
    left
    rcases ofcs x hx with e1 | ⟨z, _, e1⟩
    · have e := (hh.symm.trans e1.symm).trans e
      injection e with _ e
      omega
    · have e := e1.symm.trans e
      injection e with _ e
      omega
  have plots : ∀ z ∈ l1 ++ b :: l2, Plot m2 (nodeSize size) z := fun z hz => by
    rcases cases_of z hz with rfl | h
    · exact plot.same same (before_all _)
    · obtain ⟨_, _, _, _, hn⟩ := nodes_at z h
      exact Plot.same (node_live hn) same (before_all _)
  have top := sees2.holds _ E.header
  obtain ⟨k', full⟩ := done.tree
  refine ⟨m2, ?_, ⟨?_, ⟨(W (moved p 8)).up, k', ?_, ?_⟩, ?_, ?_, ?_, E.once, ?_⟩, ?_, same⟩
  · rw [insert_eq, run]
    exact e2
  · have h := top.dark
    rw [moved_moved, done.dark] at h
    exact h
  · have h := top.up
    rw [moved_moved] at h
    exact h
  · refine tree_below full (fun z hz => holds_node (sees2.holds _ (E.node z hz)) (plots z hz)) _ (short _ _ E.once fun z hz => ?_)
    obtain ⟨_, h, _⟩ := plots z hz
    exact (Array.getElem?_eq_some_iff.1 h).1
  · have h := top.kid .left
    rw [moved_moved, done.first] at h
    exact h
  · have h := top.kid .right
    rw [moved_moved, done.last] at h
    exact h
  · exact room_shape same (fun c _ _ => ⟨_, before_all c⟩) t.space
  · rw [hp]
    cases b0 with
    | dyn n => simpa [Owns.has] using fun h => off n h rfl
    | _ => rfl
  · refine fun n h => number_keep same (fun c i e j h1 h2 x hx i' e' => ?_) (by decide) h
    have e3 : (.loc b0 (i0 + 40) : Ptr) = .loc c i := by
      rw [hp] at e
      exact e
    injection e3 with e3 e4
    rcases ofcs x hx with e1 | ⟨z, hz, e1⟩
    · have e' := (hh.symm.trans e1.symm).trans e'
      injection e' with _ e'
      omega
    · have e' := e1.symm.trans e'
      injection e' with e' _
      exact absurd (e3.trans e'.symm) (off z hz)

end CxxMaps
