import path from "node:path";
import { fileURLToPath } from "node:url";
import { ConsoleRemotePlugin } from "@openshift-console/dynamic-plugin-sdk-webpack";

const dir = path.dirname(fileURLToPath(import.meta.url));

// OpenShift 5 publishes these shared modules as 0.0.0-fixed. An exact 4.22.0
// requirement does not satisfy that version, so accept the console's build.
const CONSOLE_SDK = [
  "@openshift-console/dynamic-plugin-sdk",
  "@openshift-console/dynamic-plugin-sdk-internal",
  "@openshift/dynamic-plugin-sdk",
];

class AcceptConsoleSdkPlugin {
  apply(compiler) {
    const Federation = compiler.webpack.container.ModuleFederationPlugin;
    if (!Federation || Federation.__rulesStudioPatched) return;
    const apply = Federation.prototype.apply;
    Federation.prototype.apply = function applyWithConsoleSdk(compilerArg) {
      const shared = this._options && this._options.shared;
      if (shared && typeof shared === "object") {
        for (const name of CONSOLE_SDK) {
          const current = shared[name];
          if (!current) continue;
          shared[name] = {
            ...(typeof current === "object" ? current : {}),
            requiredVersion: ">=0.0.0-0",
            strictVersion: false,
          };
        }
      }
      return apply.call(this, compilerArg);
    };
    Federation.__rulesStudioPatched = true;
  }
}

export default {
  mode: process.env.NODE_ENV === "production" ? "production" : "development",
  entry: {},
  context: path.resolve(dir, "src"),
  output: {
    path: path.resolve(dir, "dist"),
    filename: "[name]-bundle-[contenthash].js",
    chunkFilename: "[name]-chunk-[contenthash].js",
  },
  resolve: {
    extensions: [".ts", ".tsx", ".js", ".jsx"],
  },
  module: {
    rules: [
      {
        test: /\.tsx?$/,
        exclude: /node_modules/,
        use: [{ loader: "ts-loader", options: { configFile: path.resolve(dir, "tsconfig.json"), transpileOnly: true } }],
      },
    ],
  },
  plugins: [new AcceptConsoleSdkPlugin(), new ConsoleRemotePlugin()],
  devtool: false,
};
