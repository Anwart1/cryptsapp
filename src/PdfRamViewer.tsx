import { useEffect, useRef, useState } from "react";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorker from "pdfjs-dist/build/pdf.worker.min.mjs?url";

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorker;

export default function PdfRamViewer({ streamUrl }: { streamUrl: string }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [error, setError] = useState<string>("");
  const [pageCount, setPageCount] = useState<number>(0);

  useEffect(() => {
    let cancelled = false;

    const renderPdf = async () => {
      try {
        const loadingTask = pdfjsLib.getDocument({
          url: streamUrl,
          disableAutoFetch: false,
        });
        const pdf = await loadingTask.promise;
        if (cancelled || !containerRef.current) return;

        setPageCount(pdf.numPages);
        containerRef.current.innerHTML = "";

        for (let pageNum = 1; pageNum <= pdf.numPages; pageNum++) {
          const page = await pdf.getPage(pageNum);
          if (cancelled || !containerRef.current) return;

          const viewport = page.getViewport({ scale: 1.4 });
          const canvas = document.createElement("canvas");
          const context = canvas.getContext("2d");
          if (!context) continue;

          canvas.height = viewport.height;
          canvas.width = viewport.width;
          canvas.className = "rounded-lg shadow-lg mb-4 max-w-full h-auto bg-white";

          containerRef.current.appendChild(canvas);

          await page.render({
            canvas,
            canvasContext: context,
            viewport,
          }).promise;
        }
      } catch (err) {
        if (!cancelled) {
          setError(`PDF stream error: ${err}`);
        }
      }
    };

    renderPdf();
    return () => {
      cancelled = true;
    };
  }, [streamUrl]);

  if (error) {
    return <p className="text-xs text-red-400">{error}</p>;
  }

  return (
    <div className="w-full flex flex-col items-center">
      {pageCount > 0 && (
        <span className="text-[11px] text-[#8696a0] font-mono mb-3">
          {pageCount} {pageCount === 1 ? "Page" : "Pages"} • Streamed from RAM
        </span>
      )}
      <div ref={containerRef} className="w-full flex flex-col items-center" />
    </div>
  );
}
