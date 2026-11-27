// SPDX-License-Identifier: GPL-2.0-only
#define main ponctl_cli_main
#include "../src/ponctl.c"
#undef main

#include <assert.h>

typedef void (*print_fn)(void *context);

static char *capture_stdout(print_fn print, void *context)
{
	FILE *temporary = tmpfile();
	int saved_stdout;
	long length;
	char *output;
	assert(temporary != NULL);
	fflush(stdout);
	saved_stdout = dup(STDOUT_FILENO);
	assert(saved_stdout >= 0);
	assert(dup2(fileno(temporary), STDOUT_FILENO) >= 0);
	print(context);
	fflush(stdout);
	assert(dup2(saved_stdout, STDOUT_FILENO) >= 0);
	close(saved_stdout);
	assert(fseek(temporary, 0, SEEK_END) == 0);
	length = ftell(temporary);
	assert(length >= 0);
	assert(fseek(temporary, 0, SEEK_SET) == 0);
	output = malloc((size_t)length + 1);
	assert(output != NULL);
	assert(fread(output, 1, (size_t)length, temporary) == (size_t)length);
	output[length] = '\0';
	fclose(temporary);
	return output;
}

static void print_json_string(void *context)
{
	const struct attr_view *view = context;
	json_string(view->data, view->len);
}

static void print_status_json(void *context)
{
	status_print_json(context);
}

static void print_status_u64(void *context)
{
	status_value_json(context);
}

static void test_lossy_utf8(void)
{
	static const unsigned char raw_name[] = {'p', 'o', 'n', 0xff, 0};
	static const unsigned char expected_name[] = {'p', 'o', 'n', 0xef, 0xbf, 0xbd, 0};
	static const unsigned char truncated[] = {'x', 0xe2, 0x82, 0};
	static const unsigned char truncated_expected[] = {'x', 0xef, 0xbf, 0xbd, 0};
	static const unsigned char interrupted[] = {'x', 0xe2, 0x82, 'y', 0};
	static const unsigned char interrupted_expected[] = {'x', 0xef, 0xbf, 0xbd, 'y', 0};
	static const unsigned char invalid_pair[] = {0xff, 0xfe, 0};
	static const unsigned char pair_expected[] = {0xef, 0xbf, 0xbd, 0xef, 0xbf, 0xbd, 0};
	char *converted;
	converted = lossy_utf8((const char *)raw_name);
	assert(converted && !memcmp(converted, expected_name, sizeof(expected_name)));
	free(converted);
	converted = lossy_utf8((const char *)truncated);
	assert(converted && !memcmp(converted, truncated_expected, sizeof(truncated_expected)));
	free(converted);
	converted = lossy_utf8((const char *)interrupted);
	assert(converted && !memcmp(converted, interrupted_expected, sizeof(interrupted_expected)));
	free(converted);
	converted = lossy_utf8((const char *)invalid_pair);
	assert(converted && !memcmp(converted, pair_expected, sizeof(pair_expected)));
	free(converted);
}

static void request_header(const unsigned char *message, size_t message_len,
			  struct nlmsghdr *header, struct genlmsghdr *generic)
{
	assert(message_len >= NLMSG_HDRLEN + GENL_HDRLEN);
	memcpy(header, message, NLMSG_HDRLEN);
	memcpy(generic, message + NLMSG_HDRLEN, GENL_HDRLEN);
	assert(header->nlmsg_len == message_len);
	assert(header->nlmsg_flags & NLM_F_REQUEST);
}

static struct attr_view request_attr(const unsigned char *message, size_t message_len,
				    size_t *offset)
{
	struct attr_view view;
	assert(next_attr(message, message_len, offset, &view) == 1);
	return view;
}

static void test_request_encoding(void)
{
	unsigned char message[128], index_bytes[sizeof(uint32_t)];
	size_t message_len, offset;
	uint32_t ifindex = UINT32_C(0x12345678), decoded_index;
	uint8_t mode = 6;
	struct outgoing_attr attr;
	struct nlmsghdr nlh;
	struct genlmsghdr genl;
	struct attr_view view;
	attr.type = CTRL_ATTR_FAMILY_NAME;
	attr.data = "xpon";
	attr.len = sizeof("xpon");
	assert(encode_genl_request(message, sizeof(message), GENL_ID_CTRL,
				   CTRL_CMD_GETFAMILY, 1, 0, 9, &attr, 1,
				   &message_len) == 0);
	request_header(message, message_len, &nlh, &genl);
	assert(nlh.nlmsg_type == GENL_ID_CTRL && nlh.nlmsg_seq == 9);
	assert(genl.cmd == CTRL_CMD_GETFAMILY && genl.version == 1);
	offset = NLMSG_HDRLEN + GENL_HDRLEN;
	view = request_attr(message, message_len, &offset);
	assert(view.type == CTRL_ATTR_FAMILY_NAME && view.len == sizeof("xpon"));
	assert(!memcmp(view.data, "xpon", sizeof("xpon")));

	memcpy(index_bytes, &ifindex, sizeof(ifindex));
	attr.type = XPON_ATTR_IFINDEX;
	attr.data = index_bytes;
	attr.len = sizeof(index_bytes);
	assert(encode_genl_request(message, sizeof(message), 0x30, XPON_CMD_GET_LINE,
				   XPON_VERSION, 0, 10, &attr, 1, &message_len) == 0);
	request_header(message, message_len, &nlh, &genl);
	assert(nlh.nlmsg_type == 0x30 && genl.cmd == XPON_CMD_GET_LINE && genl.version == 1);
	offset = NLMSG_HDRLEN + GENL_HDRLEN;
	view = request_attr(message, message_len, &offset);
	assert(view.type == XPON_ATTR_IFINDEX && view.len == sizeof(index_bytes));
	memcpy(&decoded_index, view.data, sizeof(decoded_index));
	assert(decoded_index == ifindex); /* UAPI scalar bytes use host/native endian. */

	{
		struct outgoing_attr set_attrs[2] = {
			{XPON_ATTR_IFINDEX, index_bytes, sizeof(index_bytes)},
			{XPON_ATTR_MODE, &mode, sizeof(mode)},
		};
		assert(encode_genl_request(message, sizeof(message), 0x30, XPON_CMD_SET_LINE,
					   XPON_VERSION, 1, 11, set_attrs, 2,
					   &message_len) == 0);
	}
	request_header(message, message_len, &nlh, &genl);
	assert(nlh.nlmsg_type == 0x30 && (nlh.nlmsg_flags & NLM_F_ACK));
	assert(genl.cmd == XPON_CMD_SET_LINE && genl.version == XPON_VERSION);
	offset = NLMSG_HDRLEN + GENL_HDRLEN;
	view = request_attr(message, message_len, &offset);
	assert(view.type == XPON_ATTR_IFINDEX && view.len == sizeof(index_bytes));
	memcpy(&decoded_index, view.data, sizeof(decoded_index));
	assert(decoded_index == ifindex);
	view = request_attr(message, message_len, &offset);
	assert(view.type == XPON_ATTR_MODE && view.len == 1 && view.data[0] == 6);
	assert(next_attr(message, message_len, &offset, &view) == 0);

	attr.type = XPON_ATTR_IFINDEX;
	attr.data = index_bytes;
	attr.len = sizeof(index_bytes);
	assert(encode_genl_request(message, sizeof(message), 0x30, XPON_CMD_GET_STATUS,
				   XPON_VERSION, 0, 12, &attr, 1, &message_len) == 0);
	request_header(message, message_len, &nlh, &genl);
	assert(nlh.nlmsg_type == 0x30 && genl.cmd == XPON_CMD_GET_STATUS &&
	       genl.version == XPON_VERSION);
	offset = NLMSG_HDRLEN + GENL_HDRLEN;
	view = request_attr(message, message_len, &offset);
	assert(view.type == XPON_ATTR_IFINDEX && view.len == sizeof(index_bytes));
	memcpy(&decoded_index, view.data, sizeof(decoded_index));
	assert(decoded_index == ifindex);
}

static void test_attribute_and_datagram_decoding(void)
{
	unsigned char attrs[64], datagram[128], payload[32], reply[32];
	size_t attrs_len = 0, offset = 0, reply_len = 0, datagram_len;
	struct attr_view view;
	struct nlmsghdr nlh;
	struct genlmsghdr genl;
	uint8_t one = 1, two = 2;
	uint16_t family = 0x30, parsed_family = 0;
	memset(&last_error, 0, sizeof(last_error));
	append_attr(attrs, &attrs_len, XPON_ATTR_MODE, &one, sizeof(one));
	append_attr(attrs, &attrs_len, XPON_ATTR_MODE, &two, sizeof(two));
	assert(next_attr(attrs, attrs_len, &offset, &view) == 1);
	assert(view.type == XPON_ATTR_MODE && view.len == 1 && view.data[0] == one);
	assert(next_attr(attrs, attrs_len, &offset, &view) == 1);
	assert(view.type == XPON_ATTR_MODE && view.len == 1 && view.data[0] == two);
	assert(next_attr(attrs, attrs_len, &offset, &view) == 0);

	memset(&last_error, 0, sizeof(last_error));
	offset = 0;
	assert(next_attr(attrs, sizeof(struct nlattr) - 1, &offset, &view) < 0);
	memset(&last_error, 0, sizeof(last_error));
	offset = 0;
	{
		struct nlattr malformed = {.nla_len = 3, .nla_type = 1};
		memcpy(attrs, &malformed, sizeof(malformed));
		assert(next_attr(attrs, sizeof(malformed), &offset, &view) < 0);
	}
	memset(&last_error, 0, sizeof(last_error));
	offset = 0;
	{
		struct nlattr truncated = {.nla_len = sizeof(struct nlattr) + 3, .nla_type = 1};
		memcpy(attrs, &truncated, sizeof(truncated));
		assert(next_attr(attrs, sizeof(truncated), &offset, &view) < 0);
	}

	memset(&last_error, 0, sizeof(last_error));
	memset(&nlh, 0, sizeof(nlh));
	memset(&genl, 0, sizeof(genl));
	nlh.nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct nlattr) + sizeof(one);
	nlh.nlmsg_type = 0x30;
	nlh.nlmsg_seq = 77;
	genl.cmd = XPON_CMD_GET_LINE;
	genl.version = XPON_VERSION;
	memcpy(datagram, &nlh, NLMSG_HDRLEN);
	memcpy(datagram + NLMSG_HDRLEN, &genl, GENL_HDRLEN);
	memset(payload, 0, sizeof(payload));
	attrs_len = 0;
	append_attr(payload, &attrs_len, XPON_ATTR_MODE, &one, sizeof(one));
	append_attr(payload, &attrs_len, XPON_ATTR_ACTIVE_MODE, &two, sizeof(two));
	nlh.nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN + attrs_len;
	memcpy(datagram, &nlh, NLMSG_HDRLEN);
	memcpy(datagram + NLMSG_HDRLEN + GENL_HDRLEN, payload, attrs_len);
	datagram_len = nlh.nlmsg_len;
	assert(decode_genl_datagram(datagram, datagram_len, 76, reply, sizeof(reply),
				    &reply_len) == 0);
	assert(decode_genl_datagram(datagram, datagram_len, 77, reply, sizeof(reply),
				    &reply_len) == 1);
	offset = 0;
	assert(reply_len == attrs_len && next_attr(reply, reply_len, &offset, &view) == 1);
	assert(view.type == XPON_ATTR_MODE && view.data[0] == one);
	assert(next_attr(reply, reply_len, &offset, &view) == 1);
	assert(view.type == XPON_ATTR_ACTIVE_MODE && view.data[0] == two);

	attrs_len = 0;
	append_attr(attrs, &attrs_len, CTRL_ATTR_FAMILY_ID, &family, sizeof(family));
	memset(&last_error, 0, sizeof(last_error));
	assert(parse_family_id(attrs, attrs_len, &parsed_family) == 0);
	assert(parsed_family == family);
	attrs_len = 0;
	append_attr(attrs, &attrs_len, CTRL_ATTR_FAMILY_ID, &family, sizeof(family));
	{
		struct nlattr malformed = {.nla_len = 3, .nla_type = 1};
		memcpy(attrs + attrs_len, &malformed, sizeof(malformed));
		attrs_len += sizeof(malformed);
	}
	memset(&last_error, 0, sizeof(last_error));
	assert(parse_family_id(attrs, attrs_len, &parsed_family) < 0);

	memset(&last_error, 0, sizeof(last_error));
	assert(decode_genl_datagram(datagram, datagram_len - 1, 77, reply,
				    sizeof(reply), &reply_len) < 0);
	memset(&last_error, 0, sizeof(last_error));
	nlh.nlmsg_type = NLMSG_ERROR;
	nlh.nlmsg_len = NLMSG_HDRLEN + sizeof(int16_t);
	nlh.nlmsg_seq = 77;
	memcpy(datagram, &nlh, NLMSG_HDRLEN);
	assert(decode_genl_datagram(datagram, nlh.nlmsg_len, 77, reply, sizeof(reply),
				    &reply_len) < 0);
}

static void test_status_scalars_duplicates_and_json(void)
{
	struct status_value value;
	struct status_snapshot snapshot;
	uint32_t u32 = UINT32_C(0xfedcba98);
	int32_t s32 = -123456;
	uint64_t u64 = UINT64_C(18446744073709551615);
	unsigned char boolean = 1;
	char text1[] = "gpon";
	char text2[] = "xgspon";
	char json_text[] = {'a', '"', '\\', '\n', '\t', 1, 0};
	struct attr_view json_view = {.data = (unsigned char *)json_text,
					      .len = sizeof(json_text) - 1};
	char *output;
	memset(&value, 0, sizeof(value));
	value.type = STATUS_U32;
	assert(status_decode(&value, (unsigned char *)&u32, sizeof(u32)) == 0);
	assert((uint64_t)value.value.integer == u32);
	value.type = STATUS_S32;
	assert(status_decode(&value, (unsigned char *)&s32, sizeof(s32)) == 0);
	assert(value.value.integer == s32);
	value.type = STATUS_U64;
	assert(status_decode(&value, (unsigned char *)&u64, sizeof(u64)) == 0);
	assert(value.value.unsigned_integer == u64);
	value.type = STATUS_BOOL;
	assert(status_decode(&value, &boolean, sizeof(boolean)) == 0 && value.value.boolean);

	memset(&last_error, 0, sizeof(last_error));
	value.type = STATUS_U32;
	assert(status_decode(&value, (unsigned char *)&u32, sizeof(u32) - 1) < 0);
	memset(&last_error, 0, sizeof(last_error));
	value.type = STATUS_S32;
	assert(status_decode(&value, (unsigned char *)&s32, sizeof(s32) + 1) < 0);
	memset(&last_error, 0, sizeof(last_error));
	value.type = STATUS_U64;
	assert(status_decode(&value, (unsigned char *)&u64, sizeof(u64) - 1) < 0);
	memset(&last_error, 0, sizeof(last_error));
	value.type = STATUS_BOOL;
	boolean = 2;
	assert(status_decode(&value, &boolean, sizeof(boolean)) < 0);

	status_init(&snapshot);
	assert(status_assign(&snapshot, 4, 1, (unsigned char *)text1,
			     sizeof(text1)) == 0);
	assert(status_assign(&snapshot, 4, 1, (unsigned char *)text2,
			     sizeof(text2)) == 0);
	assert(!strcmp(snapshot.groups[0].fields[0].value.text.bytes, "xgspon"));
	output = capture_stdout(print_status_json, &snapshot);
	assert(!strcmp(output,
	       "{\"schema_version\":1,\"line\":{\"configured_mode\":\"xgspon\"}}\n"));
	free(output);
	status_clear(&snapshot);

	output = capture_stdout(print_json_string, &json_view);
	assert(!strcmp(output, "\"a\\\"\\\\\\n\\t\\u0001\""));
	free(output);
	memset(&value, 0, sizeof(value));
	value.type = STATUS_U64;
	value.value.unsigned_integer = u64;
	output = capture_stdout(print_status_u64, &value);
	assert(!strcmp(output, "\"18446744073709551615\""));
	free(output);
}

int main(void)
{
	test_lossy_utf8();
	test_request_encoding();
	test_attribute_and_datagram_decoding();
	test_status_scalars_duplicates_and_json();
	puts("PASS: ponctl lossy UTF-8 and Generic Netlink codec checks");
	return 0;
}
