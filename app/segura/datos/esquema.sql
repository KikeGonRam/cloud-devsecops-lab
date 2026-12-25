CREATE TABLE IF NOT EXISTS activos (
    id INTEGER PRIMARY KEY,
    host TEXT NOT NULL UNIQUE,
    descripcion TEXT NOT NULL,
    criticidad TEXT NOT NULL CHECK (criticidad IN ('alta', 'media', 'baja')),
    interno INTEGER NOT NULL DEFAULT 0
);

-- Datos ficticios. Las filas internas nunca deben salir por la búsqueda.
INSERT OR IGNORE INTO activos (id, host, descripcion, criticidad, interno) VALUES
    (1, 'localhost', 'Servidor del laboratorio', 'baja', 0),
    (2, 'web.ejemplo.test', 'Portal público', 'alta', 0),
    (3, 'correo.ejemplo.test', 'Relevo de correo', 'media', 0),
    (4, 'boveda.ejemplo.test', 'Bóveda interna', 'alta', 1);
