import React, { useEffect, useState } from "react";
import OriginalMDXComponents from "@theme-original/MDXComponents";
import type { MDXComponentsObject } from "@theme/MDXComponents";

function ResponsiveTable(props: React.TableHTMLAttributes<HTMLTableElement>) {
  return (
    <div className="bb-table-wrap" role="region" tabIndex={0} aria-label="Scrollable table">
      <table {...props} />
    </div>
  );
}

function ZoomableImage(props: React.ImgHTMLAttributes<HTMLImageElement>) {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  const src = props.src ?? "";
  const isDiagram = src.includes("architecture/") || src.includes("threat-model-map");
  const className = [props.className, isDiagram ? "bb-diagram-img" : ""].filter(Boolean).join(" ");

  return (
    <>
      <img
        {...props}
        className={className}
        loading={props.loading ?? "lazy"}
        onClick={(e) => {
          props.onClick?.(e);
          // Only open lightbox if the image isn't wrapped inside a link (e.g., SVG link)
          const anchor = (e.currentTarget as HTMLElement).closest("a");
          if (!anchor) {
            setOpen(true);
          }
        }}
        style={{
          ...props.style,
          cursor: "zoom-in"
        }}
      />
      {open && (
        <div
          className="bb-lightbox"
          role="dialog"
          aria-modal="true"
          aria-label={props.alt || "Expanded image"}
          onClick={() => setOpen(false)}
        >
          <div className="bb-lightbox-toolbar" onClick={(e) => e.stopPropagation()}>
            <span className="bb-lightbox-title">{props.alt || "Diagram"}</span>
            <button type="button" className="bb-btn" onClick={() => setOpen(false)}>
              Close (Esc)
            </button>
          </div>
          <div className="bb-lightbox-body" onClick={(e) => e.stopPropagation()}>
            <img src={props.src} alt={props.alt ?? ""} className="bb-lightbox-img" />
          </div>
        </div>
      )}
    </>
  );
}

const MDXComponents: MDXComponentsObject = {
  ...OriginalMDXComponents,
  table: ResponsiveTable,
  img: ZoomableImage
};

export default MDXComponents;
