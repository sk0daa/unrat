import { useCallback, useEffect, useState } from "react";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";
import type { HistoryItem } from "@/types";

export function useHistory() {
  const [items, setItems] = useState<HistoryItem[] | null>(null);
  const reload = useCallback(() => {
    api.history().then(setItems, (e) => (setItems([]), useUi.getState().fail("Could not read the history", e)));
  }, []);
  useEffect(reload, [reload]);
  return { items, reload };
}
