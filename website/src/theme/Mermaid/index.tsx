import React, { useEffect, useState, type ReactNode } from "react";
import OriginalMermaid from "@theme-original/Mermaid";
import type { Props } from "@theme/Mermaid";

const MIN_ZOOM = 0.6;
const MAX_ZOOM = 2.4;
const STEP = 0.2;

export default function MermaidWrapper(props: Props): ReactNode {
  const [zoom, setZoom] = useState(1);
  const [expanded, setExpanded] = useState(false);

  useEffect(() => {
    if (!expanded) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setExpanded(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [expanded]);

  const zoomOut = () => setZoom((z) => Math.max(MIN_ZOOM, Number((z - STEP).toFixed(2))));
  const zoomIn = () => setZoom((z) => Math.min(MAX_ZOOM, Number((z + STEP).toFixed(2))));
  const resetZoom = () => setZoom(1);

  return (
    <div className="bb-diagram-card">
      <div className="bb-diagram-toolbar" aria-label="Diagram controls">
        <span className="bb-diagram-label">Interactive diagram · scroll or zoom</span>
        <div className="bb-diagram-actions">
          <button type="button" className="bb-btn" onClick={zoomOut} aria-label="Zoom out diagram" disabled={zoom <= MIN_ZOOM}>
            −
          </button>
          <button type="button" className="bb-btn" onClick={resetZoom} aria-label="Reset diagram zoom">
            {Math.round(zoom * 100)}%
          </button>
          <button type="button" className="bb-btn" onClick={zoomIn} aria-label="Zoom in diagram" disabled={zoom >= MAX_ZOOM}>
            +
          </button>
          <button type="button" className="bb-btn bb-btn-primary" onClick={() => setExpanded(true)}>
            Expand
          </button>
        </div>
      </div>

      <div className="bb-diagram-viewport" tabIndex={0} role="region" aria-label="Scrollable diagram">
        <div
          className="bb-diagram-stage"
          data-zoomed={zoom !== 1 ? "true" : "false"}
          style={zoom !== 1 ? { width: `${Math.round(zoom * 100)}%` } : undefined}
        >
          <OriginalMermaid {...props} />
        </div>
      </div>

      {expanded && (
        <div
          className="bb-lightbox"
          role="dialog"
          aria-modal="true"
          aria-label="Expanded diagram"
          onClick={() => setExpanded(false)}
        >
          <div className="bb-lightbox-toolbar" onClick={(e) => e.stopPropagation()}>
            <span className="bb-lightbox-title">Expanded diagram</span>
            <div className="bb-diagram-actions">
              <button type="button" className="bb-btn" onClick={zoomOut} aria-label="Zoom out diagram" disabled={zoom <= MIN_ZOOM}>
                −
              </button>
              <button type="button" className="bb-btn" onClick={resetZoom} aria-label="Reset diagram zoom">
                {Math.round(zoom * 100)}%
              </button>
              <button type="button" className="bb-btn" onClick={zoomIn} aria-label="Zoom in diagram" disabled={zoom >= MAX_ZOOM}>
                +
              </button>
              <button type="button" className="bb-btn bb-btn-primary" onClick={() => setExpanded(false)}>
                Close (Esc)
              </button>
            </div>
          </div>
          <div className="bb-lightbox-body bb-lightbox-mermaid" onClick={(e) => e.stopPropagation()}>
            <div
              className="bb-diagram-stage bb-diagram-stage-modal"
              data-zoomed="true"
              style={{ width: `${Math.round(zoom * 100)}%` }}
            >
              <OriginalMermaid {...props} />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
