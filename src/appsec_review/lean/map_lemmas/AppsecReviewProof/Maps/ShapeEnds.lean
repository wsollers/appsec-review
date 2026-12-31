import AppsecReviewProof.Maps.ShapeErase
/-
The destructors of a map's entries, by the types of the key and the value. See `ShapeFind.lean` for how `shapes.py` uses this file.
-/

namespace CxxMaps.Shape
open CxxModel CxxProof CxxMaps

section
variable {m m' : Mem} {E : Ends} {b n : Nat} {k : Int} {q q' : Ptr} {N N' : BitVec 64} {text : List Nat} {own : List BlockId}

/- An entry that needs no destructor. -/
def destroy_none.run (_site : Nat → Site) (_this : Ptr) (_p : Ptr) : M Unit := do
  pure ()

theorem destroy_none.ok (site : Nat → Site) : Calls (fun _ => pure ()) (destroy_none.run site) := fun _ _ _ _ _ h => h

theorem nothing_ends : EndsAt (fun _ => pure ()) m b k [] := ⟨fun _ => .refl _ _⟩

/- The key is a string, the value needs no destructor. -/
def EndsText (f : Ptr → M Unit) : Prop := ∀ ⦃m b q N text⦄, StringAt m (.dyn b) 32 q N text → EndsAt f m b 32 (text.map BlockId.dyn)

/- Both are strings. -/
def EndsTexts (f : Ptr → M Unit) : Prop := ∀ ⦃m b q q' N N' text text'⦄, StringAt m (.dyn b) 32 q N text →
  StringAt m (.dyn b) 64 q' N' text' → (∀ e ∈ text', e ∉ text) → EndsAt f m b 32 ((text ++ text').map BlockId.dyn)

/- The key is a string, and `V` is the destructor of the value. -/
def EndsTextAnd (V f : Ptr → M Unit) : Prop := ∀ ⦃m b q N text own⦄, StringAt m (.dyn b) 32 q N text → EndsAt V m b 64 own →
  (∀ e ∈ own, (∀ a ∈ text, e ≠ .dyn a) ∧ e ≠ .dyn b) → EndsAt f m b 32 (text.map BlockId.dyn ++ own)

/- The key is a number of 4 or 8 bytes, and `V` is the destructor of the value. -/
def EndsNumberAnd (V f : Ptr → M Unit) : Prop := ∀ ⦃m b n own⦄, Blk m (.dyn b) .new 16 n → 40 ≤ n → EndsAt V m b 40 own → EndsAt f m b 32 own

def text_dtor.run (site : Nat → Site) (this_ : Ptr) : M Unit := do
  StdString.dtor this_ (site 0)
  pure ()

theorem text_dtor.ok (site : Nat → Site) : EndsText (text_dtor.run site) := by
  intro m b q N text t
  refine ⟨fun {m1 F} s => ?_⟩
  have t1 := t.keep s (fun j h _ => .inl ⟨rfl, h⟩) (fun e he _ => .inr (List.mem_map.2 ⟨e, he, rfl⟩))
  unfold text_dtor.run
  exact wp_then (wp_text_dtor t1 fun m2 s2 => s2.mono fun d _ _ h e he h' => h.2 (List.mem_map.2 ⟨e, he, h'.symm⟩))

def texts_dtor.run (site : Nat → Site) (this_ : Ptr) : M Unit := do
  let second : Ptr ← ptrAdd this_ 32 (site 0)
  StdString.dtor second (site 1)
  StdString.dtor this_ (site 2)
  pure ()

theorem texts_dtor.ok (site : Nat → Site) : EndsTexts (texts_dtor.run site) := by
  intro m b q q' N N' text text' t v far
  refine ⟨fun {m1 F} s => ?_⟩
  have t1 := t.keep s (fun j h _ => .inl ⟨rfl, h⟩) (fun e he _ => .inr (List.mem_map.2 ⟨e, List.mem_append_left _ he, rfl⟩))
  have v1 := v.keep s (fun j h _ => .inl ⟨rfl, by omega⟩) (fun e he _ => .inr (List.mem_map.2 ⟨e, List.mem_append_right _ he, rfl⟩))
  obtain ⟨K, A, n, hb, _, _, _⟩ := t1.block
  unfold texts_dtor.run
  cxx_step wp_ptrAdd hb
  refine wp_then (wp_text_dtor v1 fun m2 s2 => ?_)
  have t2 := t1.keep s2 (fun j _ _ e he => v1.outside e he) (fun e he j e' he' h => far e' he' (by cases h; exact he))
  refine wp_then (wp_text_dtor t2 fun m3 s3 => ?_)
  exact s2.trans s3 (fun d j _ h e he h' => h.2 (List.mem_map.2 ⟨e, List.mem_append_right _ he, h'.symm⟩))
    fun d j _ h e he h' => h.2 (List.mem_map.2 ⟨e, List.mem_append_left _ he, h'.symm⟩)

def text_and_dtor.run (site : Nat → Site) (value : Ptr → M Unit) (this_ : Ptr) : M Unit := do
  let second : Ptr ← ptrAdd this_ 32 (site 0)
  value second
  StdString.dtor this_ (site 1)
  pure ()

theorem text_and_dtor.ok (site : Nat → Site) (value : Ptr → M Unit) : EndsTextAnd value (text_and_dtor.run site value) := by
  intro m b q N text own t v far
  refine ⟨fun {m1 F} s => ?_⟩
  have t1 := t.keep s (fun j h _ => .inl ⟨rfl, h⟩) (fun e he _ => .inr (List.mem_append_left _ (List.mem_map.2 ⟨e, he, rfl⟩)))
  obtain ⟨K, A, n, hb, _, _, _⟩ := t1.block
  unfold text_and_dtor.run
  cxx_step wp_ptrAdd hb
  refine wp_then (wp_imp (v.run (s.mono ?_)) fun _ m2 s2 => ?_)
  · rintro d j _ (⟨rfl, h⟩ | he)
    · exact .inl ⟨rfl, by omega⟩
    · exact .inr (List.mem_append_right _ he)
  have t2 := t1.keep s2 (fun j _ h => ⟨fun _ => by omega, fun he => (far _ he).2 rfl⟩)
    (fun e he j => ⟨fun h => ?_, fun h => (far _ h).1 e he rfl⟩)
  · refine wp_then (wp_text_dtor t2 fun m3 s3 => ?_)
    exact s2.trans s3 (fun d j _ h => ⟨fun e => by have := h.1 e; omega, fun he => h.2 (List.mem_append_right _ he)⟩)
      fun d j _ h e he h' => h.2 (List.mem_append_left _ (List.mem_map.2 ⟨e, he, h'.symm⟩))
  · exact absurd h.symm (t1.outside e he)

def number_and_dtor.run (site : Nat → Site) (value : Ptr → M Unit) (this_ : Ptr) : M Unit := do
  let second : Ptr ← ptrAdd this_ 8 (site 0)
  value second
  pure ()

theorem number_and_dtor.ok (site : Nat → Site) (value : Ptr → M Unit) : EndsNumberAnd value (number_and_dtor.run site value) := by
  intro m b n own hb hn v
  refine ⟨fun {m1 F} s => ?_⟩
  have hb1 := hb.same_at (i := 32) s (.inl ⟨rfl, by decide⟩)
  unfold number_and_dtor.run
  cxx_step wp_ptrAdd hb1
  refine wp_then (wp_imp (v.run (s.mono ?_)) fun _ m2 s2 => ?_)
  · rintro d j _ (⟨rfl, h⟩ | h)
    · exact .inl ⟨rfl, by omega⟩
    · exact .inr h
  · exact s2.mono fun d j _ h => ⟨fun e => by have := h.1 e; omega, h.2⟩

end

end CxxMaps.Shape
