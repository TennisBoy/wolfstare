import { describe, expect, it } from "vitest";
import { TypedInputGuard } from "./typedInputGuard";

const key = (k: string, mods: Partial<{ ctrlKey: boolean; metaKey: boolean; altKey: boolean }> = {}) =>
  ({ key: k, ctrlKey: false, metaKey: false, altKey: false, isComposing: false, ...mods });
const input = (inputType: string, data: string | null, isComposing = false) =>
  ({ inputType, data, isComposing });

describe("TypedInputGuard", () => {
  it("accepts a character that follows its own keydown", () => {
    const g = new TypedInputGuard();
    g.keyDown(key("a"));
    expect(g.accept(input("insertText", "a"))).toBe(true);
  });

  it("accepts a space and shifted characters", () => {
    const g = new TypedInputGuard();
    g.keyDown(key("Shift"));
    g.keyDown(key("A"));
    expect(g.accept(input("insertText", "A"))).toBe(true);
    g.keyDown(key(" "));
    expect(g.accept(input("insertText", " "))).toBe(true);
  });

  // Voice typing (Win+H), Voice Access and dictation tools insert text with no keystroke.
  it("rejects text inserted with no keydown", () => {
    const g = new TypedInputGuard();
    expect(g.accept(input("insertText", "a"))).toBe(false);
  });

  it("rejects a multi-character insert even after a keydown", () => {
    const g = new TypedInputGuard();
    g.keyDown(key("h"));
    expect(g.accept(input("insertText", "hello"))).toBe(false);
  });

  it("rejects an insert that does not match the key pressed", () => {
    const g = new TypedInputGuard();
    g.keyDown(key("a"));
    expect(g.accept(input("insertText", "b"))).toBe(false);
  });

  it("lets one keydown approve only one character", () => {
    const g = new TypedInputGuard();
    g.keyDown(key("a"));
    expect(g.accept(input("insertText", "a"))).toBe(true);
    expect(g.accept(input("insertText", "a"))).toBe(false);
  });

  // The IME path, which voice typing uses: keydown arrives as "Process", text as a composition.
  it("rejects composition input", () => {
    const g = new TypedInputGuard();
    g.keyDown({ ...key("Process"), isComposing: true });
    expect(g.accept(input("insertCompositionText", "a", true))).toBe(false);
    expect(g.accept(input("insertText", "a", true))).toBe(false);
  });

  it("does not let a shortcut such as Ctrl+A approve a later insert", () => {
    const g = new TypedInputGuard();
    g.keyDown(key("a", { ctrlKey: true }));
    expect(g.accept(input("insertText", "a"))).toBe(false);
  });

  it.each(["insertFromPaste", "insertFromDrop", "insertReplacementText", "insertLineBreak", "historyUndo", "historyRedo"])(
    "rejects %s",
    (type) => {
      const g = new TypedInputGuard();
      g.keyDown(key("a"));
      expect(g.accept(input(type, "a"))).toBe(false);
    },
  );

  it.each(["deleteContentBackward", "deleteContentForward", "deleteWordBackward"])(
    "accepts deletion (%s)",
    (type) => {
      const g = new TypedInputGuard();
      expect(g.accept(input(type, null))).toBe(true);
    },
  );

  it("rejects an unknown or missing input type", () => {
    const g = new TypedInputGuard();
    g.keyDown(key("a"));
    expect(g.accept(input("", "a"))).toBe(false);
  });
});
