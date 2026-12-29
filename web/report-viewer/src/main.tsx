import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./reader.css";
import "./viewer.css";

createRoot(document.getElementById("root")!).render(<App />);
