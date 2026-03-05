# Sistema de Monitoreo 24/7 - Documentación Completa

## 🎯 Descripción General

Este sistema proporciona **monitoreo continuo 24/7** de dominios para detectar, extraer y analizar archivos ZIP expuestos, con especial énfasis en la detección de archivos sensibles como:

- **Claves privadas** (.key, .pem, .pkcs8, .pkcs12)
- **Certificados SSL/TLS** (.cer, .crt, .der)
- **Archivos de configuración** (.env, .conf, .cfg, .ini)
- **Dumps de bases de datos** (.sql, .db, .sqlite)
- **Código fuente** (.js, .ts, .py, .java, .go, .rb, .php)
- **Documentos de texto** (.txt, .md, .doc, .docx)

---

## 📊 Arquitectura del Sistema

### Base de Datos

Se han agregado 5 nuevas tablas a la base de datos existente:

#### 1. **domain_monitoring**
Registra dominios bajo monitoreo y estadísticas generales.

```sql
- id: INT (PK)
- domain: VARCHAR(255)
- isActive: INT (1=activo, 0=inactivo)
- monitoringInterval: INT (segundos entre escaneos)
- lastScannedAt: TIMESTAMP
- nextScanAt: TIMESTAMP
- totalScans: INT
- totalZipsFound: INT
- totalSensitiveFilesFound: INT
- createdAt: TIMESTAMP
- updatedAt: TIMESTAMP
```

#### 2. **detected_zip_files**
Registra archivos ZIP detectados durante el monitoreo.

```sql
- id: INT (PK)
- monitoringId: INT (FK)
- domain: VARCHAR(255)
- zipUrl: VARCHAR(500)
- zipFilename: VARCHAR(255)
- zipSize: INT
- zipHash: VARCHAR(255)
- statusCode: INT
- isPubliclyAccessible: INT
- extractionStatus: ENUM('pending', 'extracted', 'failed')
- extractionError: TEXT
- totalFilesExtracted: INT
- sensitiveFilesFound: INT
- detectedAt: TIMESTAMP
- extractedAt: TIMESTAMP
```

#### 3. **extracted_files**
Registra archivos extraídos de los ZIPs.

```sql
- id: INT (PK)
- zipFileId: INT (FK)
- domain: VARCHAR(255)
- filename: VARCHAR(255)
- fileExtension: VARCHAR(50)
- fileSize: INT
- fileHash: VARCHAR(255)
- filePath: TEXT
- fileContent: TEXT (primeros 5KB)
- isSensitive: INT
- sensitivityReason: TEXT
- fileType: ENUM('certificate', 'private_key', 'text_document', 'configuration', 'source_code', 'database', 'other')
- riskLevel: ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
- extractedAt: TIMESTAMP
```

#### 4. **security_alerts**
Alertas de seguridad generadas por archivos sensibles detectados.

```sql
- id: INT (PK)
- domain: VARCHAR(255)
- extractedFileId: INT (FK)
- alertType: ENUM('private_key_detected', 'certificate_detected', 'sensitive_text_detected', 'config_file_detected', 'database_dump_detected', 'source_code_detected')
- severity: ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
- description: TEXT
- filename: VARCHAR(255)
- filePath: TEXT
- details: TEXT
- isResolved: INT
- resolvedAt: TIMESTAMP
- notificationSent: INT
- notificationSentAt: TIMESTAMP
- createdAt: TIMESTAMP
```

#### 5. **monitoring_reports**
Reportes periódicos del monitoreo.

```sql
- id: INT (PK)
- domain: VARCHAR(255)
- reportDate: TIMESTAMP
- totalScansInPeriod: INT
- zipsDetected: INT
- filesExtracted: INT
- sensitiveFilesFound: INT
- criticalAlerts: INT
- highAlerts: INT
- mediumAlerts: INT
- lowAlerts: INT
- reportSummary: TEXT
- recommendations: TEXT
- createdAt: TIMESTAMP
```

---

## 🔧 Componentes del Backend

### 1. **domainMonitor.ts** - Servicio Principal de Monitoreo

**Funcionalidades:**

- ✅ Inicia monitoreo 24/7 con scheduler configurable
- ✅ Escanea dominios en busca de archivos ZIP
- ✅ Descarga y extrae ZIPs automáticamente
- ✅ Analiza contenido de archivos extraídos
- ✅ Detecta archivos sensibles (.key, .cer, .txt)
- ✅ Genera alertas de seguridad
- ✅ Genera reportes periódicos

**Métodos principales:**

```typescript
// Iniciar monitoreo de un dominio
await domainMonitor.startMonitoring('example.com', 300); // cada 5 minutos

// Detener monitoreo
await domainMonitor.stopMonitoring('example.com');

// Obtener estado de monitoreo
const status = await domainMonitor.getMonitoringStatus('example.com');

// Generar reporte
await domainMonitor.generateReport('example.com', 7); // últimos 7 días
```

### 2. **alertSystem.ts** - Sistema de Alertas

**Funcionalidades:**

- ✅ Crea alertas de seguridad automáticas
- ✅ Notificaciones en tiempo real
- ✅ Integración con webhooks
- ✅ Estadísticas de alertas
- ✅ Tendencias de alertas

**Métodos principales:**

```typescript
// Crear alerta
await alertSystem.createAlert({
  domain: 'example.com',
  alertType: 'private_key_detected',
  severity: 'CRITICAL',
  filename: 'id_rsa',
  details: '...'
});

// Obtener estadísticas
const stats = await alertSystem.getAlertStats('example.com');

// Obtener tendencias
const trends = await alertSystem.getAlertTrends('example.com');
```

### 3. **monitoringRouter.ts** - Endpoints tRPC

**Endpoints disponibles:**

```typescript
// Iniciar monitoreo (admin)
POST /trpc/monitoring.startMonitoring
{
  "domain": "example.com",
  "intervalSeconds": 300
}

// Detener monitoreo (admin)
POST /trpc/monitoring.stopMonitoring
{
  "domain": "example.com"
}

// Obtener estado de monitoreo
GET /trpc/monitoring.getMonitoringStatus
{
  "domain": "example.com"
}

// Obtener todos los dominios monitoreados (admin)
GET /trpc/monitoring.getAllMonitoredDomains

// Obtener ZIPs detectados
GET /trpc/monitoring.getDetectedZips
{
  "domain": "example.com",
  "limit": 50
}

// Obtener archivos extraídos
GET /trpc/monitoring.getExtractedFilesFromZip
{
  "zipFileId": 1
}

// Obtener archivos sensibles
GET /trpc/monitoring.getSensitiveFiles
{
  "domain": "example.com",
  "limit": 100
}

// Obtener alertas de seguridad
GET /trpc/monitoring.getSecurityAlerts
{
  "domain": "example.com",
  "limit": 100
}

// Obtener alertas sin resolver
GET /trpc/monitoring.getUnresolvedAlerts
{
  "domain": "example.com"
}

// Resolver alerta (admin)
POST /trpc/monitoring.resolveAlert
{
  "alertId": 1
}

// Obtener reportes
GET /trpc/monitoring.getMonitoringReports
{
  "domain": "example.com",
  "limit": 30
}

// Obtener estadísticas del dashboard
GET /trpc/monitoring.getDashboardStats
{
  "domain": "example.com"
}

// Generar reporte (admin)
POST /trpc/monitoring.generateReport
{
  "domain": "example.com",
  "periodDays": 7
}
```

---

## 🎨 Dashboard Frontend

### Ubicación
`/monitoring` - Accesible en la aplicación web

### Características

#### 1. **Panel de Control Principal**
- Agregar nuevos dominios para monitoreo
- Seleccionar dominio activo
- Visualizar dominios bajo monitoreo

#### 2. **Tarjetas de Estadísticas**
- Total de ZIPs encontrados
- Archivos sensibles detectados
- Total de alertas
- Problemas críticos

#### 3. **Gráficos en Tiempo Real**
- **Gráfico de Tendencias**: Alertas en los últimos 7 días
- **Gráfico de Distribución**: Severidad de alertas (pie chart)

#### 4. **Pestañas de Información Detallada**

**Pestaña: Alertas**
- Lista de todas las alertas de seguridad
- Filtrado por severidad (CRITICAL, HIGH, MEDIUM, LOW)
- Opción para resolver alertas
- Timestamps de detección

**Pestaña: Archivos ZIP**
- Lista de ZIPs detectados
- URL del archivo
- Estado de extracción
- Cantidad de archivos extraídos
- Archivos sensibles encontrados

**Pestaña: Archivos Sensibles**
- Lista de archivos sensibles detectados
- Tipo de archivo (.key, .cer, .txt, etc.)
- Razón de sensibilidad
- Nivel de riesgo

---

## 🚀 Uso del Sistema

### 1. **Iniciar Monitoreo**

```bash
# Opción 1: Usar el Dashboard
1. Ir a /monitoring
2. Ingresar dominio (ej: example.com)
3. Hacer clic en "Start Monitoring"

# Opción 2: Usar API directamente
curl -X POST http://localhost:3000/trpc/monitoring.startMonitoring \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "example.com",
    "intervalSeconds": 300
  }'
```

### 2. **Visualizar Resultados**

```bash
# Obtener estadísticas del dashboard
curl http://localhost:3000/trpc/monitoring.getDashboardStats \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'

# Obtener alertas
curl http://localhost:3000/trpc/monitoring.getSecurityAlerts \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "limit": 100}'
```

### 3. **Resolver Alertas**

```bash
curl -X POST http://localhost:3000/trpc/monitoring.resolveAlert \
  -H "Content-Type: application/json" \
  -d '{"alertId": 1}'
```

### 4. **Generar Reportes**

```bash
curl -X POST http://localhost:3000/trpc/monitoring.generateReport \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "example.com",
    "periodDays": 7
  }'
```

---

## 🔐 Detección de Archivos Sensibles

### Algoritmo de Análisis

El sistema utiliza múltiples técnicas para detectar archivos sensibles:

#### 1. **Extensión de Archivo**
```
.key, .pem, .pkcs8, .pkcs12 → Claves privadas
.cer, .crt, .der → Certificados
.env, .conf, .cfg, .ini → Configuración
.sql, .db, .sqlite → Bases de datos
.js, .ts, .py, .java, .go, .rb, .php → Código fuente
```

#### 2. **Análisis de Contenido**
```
"private key" → Clave privada
"begin certificate" → Certificado
"password=", "api_key=", "secret=" → Credenciales
"insert into", "create table" → Base de datos
```

#### 3. **Nombre de Archivo**
```
*config*, *settings*, *backup*, *dump* → Archivos sensibles
```

### Niveles de Riesgo

| Severidad | Descripción | Ejemplos |
|-----------|-------------|----------|
| **CRITICAL** | Riesgo inmediato | Claves privadas, configuración con credenciales |
| **HIGH** | Riesgo significativo | Certificados, código fuente con credenciales |
| **MEDIUM** | Riesgo moderado | Archivos de configuración, dumps de BD |
| **LOW** | Riesgo bajo | Código fuente sin credenciales |

---

## 📈 Monitoreo Continuo

### Scheduler de Monitoreo

El sistema ejecuta escaneos periódicamente según el intervalo configurado:

```
Intervalo por defecto: 300 segundos (5 minutos)
Intervalo mínimo: 60 segundos (1 minuto)
Intervalo máximo: 86400 segundos (24 horas)
```

### Proceso de Escaneo

```
1. Verificar dominios activos
2. Para cada dominio:
   a. Escanear rutas comunes de archivos ZIP
   b. Detectar ZIPs públicamente accesibles
   c. Descargar ZIPs encontrados
   d. Extraer contenido
   e. Analizar cada archivo
   f. Generar alertas para archivos sensibles
   g. Guardar resultados en base de datos
3. Actualizar estadísticas de monitoreo
4. Programar siguiente escaneo
```

---

## 🔔 Sistema de Notificaciones

El sistema soporta múltiples canales de notificación:

### 1. **Notificaciones en Tiempo Real**
- Dashboard actualizado automáticamente
- Alertas visibles inmediatamente

### 2. **Webhooks**
```typescript
await alertSystem.sendWebhookNotification(
  'https://your-webhook-url.com/alerts',
  'example.com',
  'private_key_detected',
  'CRITICAL',
  'id_rsa',
  'Private key detected in ZIP file'
);
```

### 3. **Email** (Implementación futura)
```typescript
await alertSystem.sendEmailNotification(
  'admin@example.com',
  'example.com',
  'private_key_detected',
  'CRITICAL',
  'id_rsa'
);
```

### 4. **Slack** (Implementación futura)
```typescript
await alertSystem.sendSlackNotification(
  'https://hooks.slack.com/services/...',
  'example.com',
  'private_key_detected',
  'CRITICAL',
  'id_rsa'
);
```

---

## 📊 Reportes y Análisis

### Tipos de Reportes

#### 1. **Reporte de Monitoreo Periódico**
```
Período: Últimos 7 días
- Total de escaneos realizados
- ZIPs detectados
- Archivos extraídos
- Archivos sensibles encontrados
- Desglose de alertas por severidad
- Recomendaciones de remediación
```

#### 2. **Estadísticas en Tiempo Real**
```
- Alertas críticas no resueltas
- Tendencias de detección
- Tipos de alertas más comunes
- Dominios con mayor riesgo
```

---

## 🛠️ Configuración Avanzada

### Variables de Entorno

```bash
# Base de datos
DATABASE_URL=mysql://user:password@localhost:3306/bug_bounty

# Monitoreo
MONITORING_INTERVAL=300  # segundos
MONITORING_TIMEOUT=30000  # milisegundos
MONITORING_TEMP_DIR=.monitor-temp

# Notificaciones
WEBHOOK_URL=https://your-webhook-url.com/alerts
SLACK_WEBHOOK=https://hooks.slack.com/services/...
EMAIL_SERVICE=smtp://...
```

### Personalización de Reglas de Detección

Para agregar nuevas reglas de detección, editar `server/domainMonitor.ts`:

```typescript
private analyzeFile(filename: string, extension: string, content: string) {
  // Agregar nuevas reglas aquí
  if (extension === '.custom' && content.includes('sensitive_pattern')) {
    return {
      fileType: 'custom_type',
      riskLevel: 'CRITICAL',
      isSensitive: true,
      sensitivityReason: 'Custom sensitive pattern detected'
    };
  }
}
```

---

## 🐛 Troubleshooting

### Problema: El monitoreo no inicia

**Solución:**
1. Verificar que la base de datos está disponible
2. Verificar que el dominio es válido
3. Revisar logs: `tail -f /tmp/terminal-bg-*.log`

### Problema: No se detectan ZIPs

**Solución:**
1. Verificar que el dominio tiene ZIPs públicamente accesibles
2. Revisar las rutas de escaneo en `domainMonitor.ts`
3. Aumentar el intervalo de monitoreo

### Problema: Alertas no se generan

**Solución:**
1. Verificar que los archivos son realmente sensibles
2. Revisar las reglas de detección en `analyzeFile()`
3. Verificar que la base de datos está guardando registros

---

## 📝 Notas de Seguridad

⚠️ **Importante:**

1. **Almacenamiento de Contenido**: El sistema almacena los primeros 5KB del contenido de archivos para análisis. Considerar implicaciones de privacidad.

2. **Acceso a Datos**: Solo administradores pueden iniciar/detener monitoreo y resolver alertas.

3. **Limpieza de Archivos Temporales**: Los archivos ZIP descargados se eliminan automáticamente después del análisis.

4. **Hashing de Archivos**: Se utiliza SHA-256 para crear hashes únicos de archivos.

5. **Auditoría**: Todos los eventos se registran en la base de datos con timestamps.

---

## 📚 Referencia Rápida

| Acción | Endpoint | Método |
|--------|----------|--------|
| Iniciar monitoreo | `/trpc/monitoring.startMonitoring` | POST |
| Detener monitoreo | `/trpc/monitoring.stopMonitoring` | POST |
| Obtener estado | `/trpc/monitoring.getMonitoringStatus` | GET |
| Listar dominios | `/trpc/monitoring.getAllMonitoredDomains` | GET |
| Obtener ZIPs | `/trpc/monitoring.getDetectedZips` | GET |
| Obtener alertas | `/trpc/monitoring.getSecurityAlerts` | GET |
| Resolver alerta | `/trpc/monitoring.resolveAlert` | POST |
| Dashboard | `/monitoring` | GET |

---

## 🎓 Ejemplos de Uso

### Ejemplo 1: Monitorear un dominio y obtener alertas

```bash
# 1. Iniciar monitoreo
curl -X POST http://localhost:3000/trpc/monitoring.startMonitoring \
  -H "Content-Type: application/json" \
  -d '{"domain": "vulnerable-site.com", "intervalSeconds": 300}'

# 2. Esperar a que se complete el primer escaneo (5 minutos)
sleep 300

# 3. Obtener alertas
curl http://localhost:3000/trpc/monitoring.getSecurityAlerts \
  -H "Content-Type: application/json" \
  -d '{"domain": "vulnerable-site.com"}'

# 4. Resolver alertas críticas
curl -X POST http://localhost:3000/trpc/monitoring.resolveAlert \
  -H "Content-Type: application/json" \
  -d '{"alertId": 1}'
```

### Ejemplo 2: Generar reporte semanal

```bash
curl -X POST http://localhost:3000/trpc/monitoring.generateReport \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "periodDays": 7}'

# Obtener reportes generados
curl http://localhost:3000/trpc/monitoring.getMonitoringReports \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "limit": 10}'
```

---

## 📞 Soporte

Para reportar problemas o sugerencias, contactar al equipo de desarrollo.

**Versión**: 1.0.0  
**Última actualización**: Marzo 2026
