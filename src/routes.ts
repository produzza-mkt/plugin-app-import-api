import * as credentials from "./routes/import-credentials";
import * as migration from "./routes/migration";

/** Route handlers by the path they answer under /api, picked up by the build's generated app registry. */
export default {
	"import-credentials": credentials,
	"migration/v1/[...op]": migration,
};
