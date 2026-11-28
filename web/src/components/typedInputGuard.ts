/// Lets the unlock entry accept only text that was typed one key at a time.
///
/// Voice typing (Win+H), Voice Access, dictation tools, the emoji/clipboard panels and autofill
/// all insert text without a matching keystroke — as a composition, or a multi-character insert
/// preceded by no keydown (or by an IME "Process" keydown). Retyping the challenge is the friction
/// the lock relies on; dictating it would remove most of that friction.
///
/// This is friction, not security: the server cannot see keystrokes, and an administrator can
/// always POST the text to the API directly, or synthesize real keystrokes. It closes the
/// low-effort path, the same way the PNG-only challenge does.
///
/// Fails closed: any input type not explicitly allowed is rejected.
export interface GuardKeyEvent {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  isComposing: boolean;
}

export interface GuardInputEvent {
  inputType: string;
  data: string | null;
  isComposing: boolean;
}

export class TypedInputGuard {
  // The character the last keydown would type. Each approves at most one insert.
  private pending: string | null = null;

  keyDown(e: GuardKeyEvent): void {
    // A shortcut (Ctrl+A, Win+H) types nothing, so it must not approve a later insert.
    // Alt is included: the challenge is plain ASCII, so AltGr characters never belong in it.
    if (e.isComposing || e.ctrlKey || e.metaKey || e.altKey || e.key.length !== 1) {
      this.pending = null;
      return;
    }
    this.pending = e.key;
  }

  accept(e: GuardInputEvent): boolean {
    // Removing text can't bring in anything that wasn't typed.
    if (e.inputType.startsWith("delete")) return true;

    const expected = this.pending;
    this.pending = null;
    return (
      e.inputType === "insertText" &&
      !e.isComposing &&
      expected !== null &&
      e.data === expected
    );
  }
}
