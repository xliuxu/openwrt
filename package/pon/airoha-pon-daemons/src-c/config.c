/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include "pond.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int split_line(const char *line, char fields[3][POND_VALUE_LEN],
		      int *count)
{
	size_t n = 0, pos = 0;
	char quote = 0;
	int escaped = 0, field_started = 0;
	*count = 0;
	while (line[n]) {
		unsigned char c = (unsigned char)line[n++];
		if (escaped) {
			if (*count >= 3 || pos + 1 >= POND_VALUE_LEN)
				return -1;
			fields[*count][pos++] = (char)c;
			escaped = 0;
			field_started = 1;
			continue;
		}
		if (c == '\\' && quote != '\'') {
			escaped = 1;
			continue;
		}
		if (quote) {
			if (c == (unsigned char)quote)
				quote = 0;
			else {
				if (*count >= 3 || pos + 1 >= POND_VALUE_LEN)
					return -1;
				fields[*count][pos++] = (char)c;
			}
			continue;
		}
		if (c == '\'' || c == '"') {
			quote = (char)c;
			field_started = 1;
			continue;
		}
		if (c == '#')
			break;
		if (isspace(c)) {
			if (field_started) {
				if (*count >= 3)
					return -1;
				fields[*count][pos] = 0;
				++*count;
				pos = 0;
				field_started = 0;
			}
			continue;
		}
		if (*count >= 3 || pos + 1 >= POND_VALUE_LEN)
			return -1;
		fields[*count][pos++] = (char)c;
		field_started = 1;
	}
	if (escaped || quote)
		return -1;
	if (field_started) {
		if (*count >= 3)
			return -1;
		fields[*count][pos] = 0;
		++*count;
	}
	return 0;
}
static struct pond_option *find_option(struct pond_section *s, const char *key)
{
	size_t i;
	for (i = 0; i < s->option_count; ++i)
		if (!strcmp(s->options[i].key, key))
			return &s->options[i];
	if (s->option_count >= POND_CONFIG_OPTIONS)
		return NULL;
	struct pond_option *o = &s->options[s->option_count++];
	memset(o, 0, sizeof(*o));
	if (strlen(key) >= sizeof(o->key)) {
		--s->option_count;
		return NULL;
	}
	memcpy(o->key, key, strlen(key) + 1);
	return o;
}
int pond_config_load(const char *path, struct pond_config *cfg, char *err,
		     size_t errlen)
{
	FILE *fp = fopen(path, "r");
	char *line = NULL;
	size_t cap = 0;
	ssize_t got;
	unsigned no = 0;
	struct pond_section *current = NULL;
	memset(cfg, 0, sizeof(*cfg));
	if (!fp) {
		snprintf(err, errlen, "%s: %s", path, strerror(errno));
		return -1;
	}
	while ((got = getline(&line, &cap, fp)) >= 0) {
		char fields[3][POND_VALUE_LEN] = {{0}};
		int count;
		(void)got;
		++no;
		if (split_line(line, fields, &count) || count == 1 ||
		    count > 3) {
			snprintf(
			    err, errlen,
			    "line %u: invalid or unterminated UCI statement",
			    no);
			goto fail;
		}
		if (!count)
			continue;
		if (!strcmp(fields[0], "config") &&
		    (count == 2 || count == 3)) {
			if (cfg->count >= POND_CONFIG_SECTIONS) {
				snprintf(err, errlen,
					 "line %u: too many sections", no);
				goto fail;
			}
			if (strlen(fields[1]) >=
				sizeof(cfg->sections[0].kind) ||
			    (count == 3 && strlen(fields[2]) >=
					       sizeof(cfg->sections[0].name))) {
				snprintf(err, errlen,
					 "line %u: section name too long", no);
				goto fail;
			}
			current = &cfg->sections[cfg->count++];
			memcpy(current->kind, fields[1], strlen(fields[1]) + 1);
			if (count == 3)
				memcpy(current->name, fields[2],
				       strlen(fields[2]) + 1);
			else
				snprintf(current->name, sizeof(current->name),
					 "cfg%u", no);
		} else if ((!strcmp(fields[0], "option") ||
			    !strcmp(fields[0], "list")) &&
			   count == 3) {
			if (!current) {
				snprintf(err, errlen,
					 "line %u: option before config", no);
				goto fail;
			}
			struct pond_option *o = find_option(current, fields[1]);
			if (!o) {
				snprintf(err, errlen,
					 "line %u: too many options", no);
				goto fail;
			}
			if (!strcmp(fields[0], "list") && o->value[0]) {
				size_t used = strlen(o->value),
				       add = strlen(fields[2]);
				if (used + add + 2 >= sizeof(o->value)) {
					snprintf(err, errlen,
						 "line %u: list too long", no);
					goto fail;
				}
				o->value[used++] = ' ';
				memcpy(o->value + used, fields[2], add + 1);
			} else
				snprintf(o->value, sizeof(o->value), "%s",
					 fields[2]);
		} else {
			snprintf(err, errlen, "line %u: invalid UCI statement",
				 no);
			goto fail;
		}
	}
	free(line);
	fclose(fp);
	return 0;
fail:
	free(line);
	fclose(fp);
	return -1;
}
const struct pond_section *pond_config_section(const struct pond_config *c,
					       const char *kind,
					       const char *name)
{
	size_t i;
	for (i = 0; i < c->count; i++)
		if (!strcmp(c->sections[i].kind, kind) &&
		    !strcmp(c->sections[i].name, name))
			return &c->sections[i];
	return NULL;
}
const struct pond_section *pond_config_linked(const struct pond_config *c,
					      const char *kind,
					      const char *line)
{
	size_t i;
	for (i = 0; i < c->count; i++) {
		const char *v;
		if (strcmp(c->sections[i].kind, kind))
			continue;
		v = pond_option(&c->sections[i], "line");
		if (v && !strcmp(v, line))
			return &c->sections[i];
	}
	return NULL;
}
const char *pond_option(const struct pond_section *s, const char *key)
{
	size_t i;
	if (!s)
		return NULL;
	for (i = 0; i < s->option_count; i++)
		if (!strcmp(s->options[i].key, key))
			return s->options[i].value;
	return NULL;
}
int pond_hex_decode(const char *text, uint8_t *out, size_t cap)
{
	size_t i, n = strlen(text);
	if ((n & 1) || n / 2 > cap)
		return -1;
	for (i = 0; i < n / 2; i++) {
		char b[3] = {text[2 * i], text[2 * i + 1], 0}, *end;
		long v = strtol(b, &end, 16);
		if (*end)
			return -1;
		out[i] = (uint8_t)v;
	}
	return (int)(n / 2);
}
void pond_fixed_width(uint8_t *out, size_t width, const char *text)
{
	size_t n = text ? strlen(text) : 0;
	memset(out, 0, width);
	if (n > width)
		n = width;
	if (n)
		memcpy(out, text, n);
}
