import "dotenv/config";
import express from "express";
import { createServer } from "http";
import net from "net";
import { createExpressMiddleware } from "@trpc/server/adapters/express";
import { registerOAuthRoutes } from "./oauth";
import { registerChatRoutes } from "./chat";
import { appRouter } from "../routers";
import { createContext } from "./context";
import { serveStatic, setupVite } from "./vite";

function isPortAvailable(port: number): Promise<boolean> {
  return new Promise(resolve => {
    const server = net.createServer();
    server.listen(port, () => {
      server.close(() => resolve(true));
    });
    server.on("error", () => resolve(false));
  });
}

async function findAvailablePort(startPort: number = 3000): Promise<number> {
  for (let port = startPort; port < startPort + 20; port++) {
    if (await isPortAvailable(port)) {
      return port;
    }
  }
  throw new Error(`No available port found starting from ${startPort}`);
}

async function startServer() {
  const app = express();
  
  // Dynamic Deployment Logic for Vercel Multiplexing
  const projectName = process.env.VERCEL_GIT_REPO_SLUG || "PANEL-SEGURIDAD";
  const deploymentId = process.env.VERCEL_URL || "localhost";
  
  console.log(`[Ghost Deploy] Initializing instance: ${projectName} (${deploymentId})`);

  // Configure body parser with larger size limit for file uploads
  app.use(express.json({ limit: "50mb" }));
  app.use(express.urlencoded({ limit: "50mb", extended: true }));

  // Health check for Vercel
  app.get("/api/health", (req, res) => {
    res.json({ status: "active", instance: projectName, ghostMode: true });
  });

  // OAuth callback under /api/oauth/callback
  registerOAuthRoutes(app);
  // Chat API with streaming and tool calling
  registerChatRoutes(app);
  // tRPC API
  app.use(
    "/api/trpc",
    createExpressMiddleware({
      router: appRouter,
      createContext,
    })
  );

  // Vercel Serverless Adaptation
  if (process.env.VERCEL) {
    // In Vercel, we export the app as a serverless function
    serveStatic(app);
    return app;
  }

  const server = createServer(app);
  // development mode uses Vite, production mode uses static files
  if (process.env.NODE_ENV === "development") {
    await setupVite(app, server);
  } else {
    serveStatic(app);
  }

  const preferredPort = parseInt(process.env.PORT || "3000");
  const port = await findAvailablePort(preferredPort);

  server.listen(port, () => {
    console.log(`Server running on http://localhost:${port}/`);
  });
}

// Export for Vercel Serverless
const appPromise = startServer();
export default async (req: any, res: any) => {
  const app = await appPromise;
  if (typeof app === 'function') {
    return app(req, res);
  }
};

startServer().catch(console.error);
