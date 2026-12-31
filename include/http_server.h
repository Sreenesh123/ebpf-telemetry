#ifndef HTTP_SERVER_H
#define HTTP_SERVER_H

#include <stdint.h>
#include "metrics.h"

struct http_exporter;

struct http_exporter *http_exporter_start(uint16_t port);
void http_exporter_update(struct http_exporter *exp, const struct metrics_snapshot *snap);
void http_exporter_stop(struct http_exporter *exp);

#endif
