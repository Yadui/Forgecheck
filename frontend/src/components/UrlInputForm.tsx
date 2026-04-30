import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Play, Globe } from "lucide-react";

interface UrlInputFormProps {
  onRun: (url: string) => void;
  running: boolean;
}

export function UrlInputForm({ onRun, running }: UrlInputFormProps) {
  const [url, setUrl] = useState("http://localhost:4500");

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!running && url.trim()) onRun(url.trim());
      }}
      className="flex flex-col gap-3 sm:flex-row sm:items-center"
    >
      <div className="flex flex-1 items-center gap-2 rounded-md border border-slate-700 bg-slate-900 pl-3 focus-within:border-cyan-400 focus-within:ring-2 focus-within:ring-cyan-400/30">
        <Globe className="h-4 w-4 text-slate-500" aria-hidden />
        <Input
          type="url"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="http://localhost:4500"
          required
          disabled={running}
          aria-label="Target URL"
          className="border-0 bg-transparent shadow-none focus-visible:ring-0 focus-visible:border-transparent text-slate-100"
        />
      </div>
      <Button type="submit" disabled={running} size="lg">
        <Play className="h-4 w-4" />
        {running ? "Running" : "Run scan"}
      </Button>
    </form>
  );
}
