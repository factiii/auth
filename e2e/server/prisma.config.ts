import path from 'node:path';
import { defineConfig } from 'prisma/config';

import { DATABASE_URL } from '../ports';

export default defineConfig({
  schema: path.join(__dirname, 'schema.prisma'),
  datasource: {
    url: DATABASE_URL,
  },
});
