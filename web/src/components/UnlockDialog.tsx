import { useEffect, useRef, useState } from "react";
import type { ActiveSessionDto } from "../api/types";
import { api, ApiError } from "../api/client";
import { formatDuration } from "../format";
import { TypedInputGuard } from "./typedInputGuard";

interface Props {
  session: ActiveSessionDto;
  onClose: () => void;
  onStopped: () => void;
}

/// Stops an active session. A random-text lock shows the string as an image (never as text a
/// script could read) and makes you retype it exactly; paste, dictation and other input that
/// isn't typed key by key is refused. A timed lock can't be
/// stopped at all, and the server enforces every decision regardless of what this dialog sends.
export function UnlockDialog({ session, onClose, onStopped }: Props) {
  const [entry, setEntry] = useState("");
  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Where a refused retype first went wrong. The server reports only the first wrong position,
  // never the expected character — that stays in the image.
  const [mismatch, setMismatch] = useState<number | null>(null);
  const [cooldown, setCooldown] = useState(0);
  const retypeRef = useRef<HTMLTextAreaElement>(null);
  // Accepts only characters typed key by key, so the challenge can't be dictated (Win+H).
  const guard = useRef(new TypedInputGuard());
  const [inputRefused, setInputRefused] = useState(false);

  // Count down the server's cooldown so Stop re-enables when it will be accepted.
  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = setTimeout(() => setCooldown((s) => s - 1), 1000);
    return () => clearTimeout(timer);
  }, [cooldown]);

  // Select the wrong character in the entry: that highlights it, scrolls it into view, and
  // typing the right one replaces it.
  useEffect(() => {
    const box = retypeRef.current;
    if (mismatch === null || !box) return;
    box.focus();
    box.setSelectionRange(mismatch, mismatch + 1);
  }, [mismatch]);

  const isPassword = session.lockKind === "password";
  const isRandomText = session.lockKind === "randomtext";
  const expectedLength = session.unlockTextLength ?? 0;

  // Bumped whenever the server has replaced the challenge, to load the new image.
  const [challengeVersion, setChallengeVersion] = useState(0);
  const [wasReset, setWasReset] = useState(false);

  // Leaving the page — hiding the tab or switching to another window — replaces the challenge
  // with new words of the same length, so the text can't be carried into another app and
  // whatever was typed is void. The reset is requested on leaving (not on return), so it
  // happens even if the user never comes back to this tab. Closing the dialog does the same.
  useEffect(() => {
    if (!isRandomText) return;
    const id = session.blockListId;
    let pendingReset: Promise<unknown> | null = null;

    const leave = () => {
      if (pendingReset) return;  // blur and visibilitychange both fire; reset once per leave
      pendingReset = api.resetChallenge(id).catch(() => undefined);
    };
    const comeBack = async () => {
      if (!pendingReset || document.visibilityState === "hidden") return;
      const reset = pendingReset;
      pendingReset = null;
      await reset;  // load the image only after the server has replaced the text
      setEntry("");
      setMismatch(null);
      setError(null);
      setWasReset(true);
      setChallengeVersion((v) => v + 1);
    };
    const onVisibility = () => (document.visibilityState === "hidden" ? leave() : comeBack());

    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("blur", leave);
    window.addEventListener("focus", comeBack);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("blur", leave);
      window.removeEventListener("focus", comeBack);
      if (!pendingReset) void api.resetChallenge(id).catch(() => undefined);
    };
  }, [isRandomText, session.blockListId]);

  // Load the unlock text as an image (only for a random-text lock).
  useEffect(() => {
    if (!isRandomText) return;
    let revoked: string | null = null;
    setImageUrl(null);
    api.unlockImageUrl(session.blockListId)
      .then((url) => { revoked = url; setImageUrl(url); })
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)));
    return () => { if (revoked) URL.revokeObjectURL(revoked); };
  }, [isRandomText, session.blockListId, challengeVersion]);

  async function stop() {
    setError(null);
    setMismatch(null);
    setBusy(true);
    try {
      if (isPassword || isRandomText) await api.unlock(session.blockListId, entry);
      else await api.stop(session.blockListId);
      onStopped();
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.status === 423) {
        setError(
          `This block is locked for another ${formatDuration(e.remainingSeconds ?? session.remainingSeconds)}. `
          + "There is no way to end it early.",
        );
      } else if (e instanceof ApiError && e.status === 401 && isRandomText) {
        setCooldown(e.retryAfterSeconds ?? 0);
        if (e.mismatchIndex !== undefined) {
          setMismatch(e.mismatchIndex);
          setError(null);
        } else {
          setError("That doesn't match — check every character.");
        }
      } else if (e instanceof ApiError && e.status === 429) {
        setCooldown(e.retryAfterSeconds ?? 1);
        setError(e.message);
      } else if (e instanceof ApiError && e.status === 401) {
        setError("Incorrect password.");
      } else {
        setError(e instanceof ApiError ? e.message : String(e));
      }
      setBusy(false);
    }
  }

  const block = (e: React.SyntheticEvent) => e.preventDefault();

  return (
    <div className="overlay" onClick={onClose}>
      <div
        className="dialog"
        onClick={(e) => e.stopPropagation()}
        style={isRandomText ? { width: "min(46rem, 100%)" } : undefined}
      >
        <h3>Stop "{session.blockListName}"</h3>

        {isPassword && (
          <>
            <label htmlFor="pw">Password</label>
            <input
              id="pw"
              type="password"
              autoFocus
              value={entry}
              onChange={(e) => setEntry(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && stop()}
            />
          </>
        )}

        {isRandomText && (
          <>
            <label>Retype this exactly ({expectedLength} characters) — type it, no pasting or dictation</label>
            <div className="meta">Leaving this page replaces the text with new words.</div>
            {wasReset && (
              <div className="error">You left the page, so the text was replaced and your entry cleared.</div>
            )}
            {imageUrl
              ? <div className="challenge-image">
                  <img src={imageUrl} alt="" draggable={false} onContextMenu={block} />
                </div>
              : <div className="meta">Loading…</div>}
            <label htmlFor="retype">Your entry</label>
            <textarea
              id="retype"
              ref={retypeRef}
              autoFocus
              value={entry}
              onKeyDown={(e) => guard.current.keyDown({
                key: e.key, ctrlKey: e.ctrlKey, metaKey: e.metaKey, altKey: e.altKey,
                isComposing: e.nativeEvent.isComposing,
              })}
              onChange={(e) => {
                // A refused input is dropped by not updating state: React then puts the
                // controlled value back. This also covers compositions, whose beforeinput
                // can't be cancelled.
                const native = e.nativeEvent as InputEvent;
                const accepted = guard.current.accept({
                  inputType: native.inputType ?? "",
                  data: native.data ?? null,
                  isComposing: native.isComposing ?? false,
                });
                setInputRefused(!accepted);
                if (!accepted) return;
                setEntry(e.target.value);
                setMismatch(null);
              }}
              onPaste={block}
              onDrop={block}
              onContextMenu={block}
              rows={5}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              style={{ width: "100%", fontFamily: "monospace", wordBreak: "break-all", resize: "none" }}
            />
            {inputRefused && (
              <div className="error">Only typed keys are accepted — dictation, pasting and autofill are turned off.</div>
            )}
            <div className="meta">{entry.length} / {expectedLength} characters</div>
            {mismatch !== null && <MismatchHint entry={entry} index={mismatch} expectedLength={expectedLength} />}
          </>
        )}

        {!isPassword && !isRandomText && <p>Stop this block now?</p>}

        {error && <div className="error">{error}</div>}

        <div className="dialog-actions">
          <button onClick={onClose} disabled={busy}>Cancel</button>
          <button
            className="danger"
            onClick={stop}
            disabled={busy || cooldown > 0 || ((isPassword || isRandomText) && !entry)}
          >
            {cooldown > 0 ? `Wait ${cooldown}s` : "Stop"}
          </button>
        </div>
      </div>
    </div>
  );
}

const HINT_CONTEXT = 20;

/// Names the first wrong character and shows it in place within a short stretch of the user's own
/// entry. Only what they typed is shown — never what it should have been. You can submit a partial
/// entry to check your progress so far, so "ends too early" is an ordinary outcome, not an error.
function MismatchHint({ entry, index, expectedLength }: { entry: string; index: number; expectedLength: number }) {
  const typed = entry[index];
  const start = Math.max(0, index - HINT_CONTEXT);
  const end = Math.min(entry.length, index + HINT_CONTEXT + 1);

  return (
    <div className="error">
      {typed === undefined
        ? <>Correct so far — the text continues after character {index}.</>
        : index >= expectedLength
          ? <>Too long — the text ends after character {expectedLength}; delete from character {index + 1} on.</>
          : <>Character {index + 1} is wrong — you typed <code>{typed === " " ? "a space" : typed}</code>.</>}
      {typed !== undefined && (
        <div style={{ fontFamily: "monospace", whiteSpace: "pre", overflow: "hidden", marginTop: 4 }}>
          {start > 0 && "…"}
          {entry.slice(start, index)}
          <mark>{typed === " " ? "␣" : typed}</mark>
          {entry.slice(index + 1, end)}
          {end < entry.length && "…"}
        </div>
      )}
    </div>
  );
}
