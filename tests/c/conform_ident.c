/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* S2.1: a file is (fsid, ino, gen, stream), and every field counts. Each
 * pair below would be one file under a weaker identity. (fsid, ino) alone
 * merges a recycled inode with the old one, and a file with its streams.
 * Folding gen into fsid (fsid ^ gen) and the stream into ino
 * (ino ^ stream) merges the other pairs. Each pair must stay apart in every
 * kind of state. */
#include <stdlib.h>
#include <string.h>

#include "conform.h"

#define NS 0x7a11u

static tnl_ctx *ctx;

static treq req(tnl_fileid file, uint32_t access, uint32_t share)
{
	return (treq){
		.file = file, .access = nt(access), .share = share,
	};
}

static int info_of(const tnl_fileid *file, tnl_file_info *file_info)
{
	memset(file_info, 0, sizeof(*file_info));
	return api.file_info(ctx, file, file_info);
}

/* Whether file_a and file_b are a file and one of its streams. A DELETE open of
 * stream 0 meets a stream's open that does not share delete (S3.4 step 2),
 * so such a pair is tested without delete access. */
static int file_and_stream(tnl_fileid file_a, tnl_fileid file_b)
{
	return file_a.fsid == file_b.fsid && file_a.ino == file_b.ino && file_a.gen == file_b.gen &&
	       (file_a.stream == 0) != (file_b.stream == 0);
}

/* Share modes of one never meet the other. Delete pending of one meets the
 * other only when the other is one of its streams. */
static void share_apart(const char *label, tnl_fileid file_a, tnl_fileid file_b,
			struct peer *peer1, struct peer *peer2)
{
	uint32_t access = file_and_stream(file_a, file_b) ? TNL_READ | TNL_WRITE : SHARE_ALL;
	treq req_a = req(file_a, access, 0), req_b = req(file_b, access, 0);
	treq req_a2 = req(file_a, TNL_READ, SHARE_ALL), req_b2 = req(file_b, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_b, res_a2;
	tnl_close_res close_res;
	tnl_file_info file_info;
	int status;
	/* When file_b is a stream of file_a, a delete-pending file takes no new open of
	 * its streams (S5.3, MS-FSA 2.1.1.4). */
	int stream_of_a = file_a.stream == 0 && file_b.stream != 0 && file_a.fsid == file_b.fsid &&
		  file_a.ino == file_b.ino && file_a.gen == file_b.gen;

	EQ(p_open(peer1, 0, &req_a, &res_a), TNL_OK);
	status = p_open(peer2, 0, &req_b, &res_b);
	EXPECT(status == TNL_OK, "%s: share modes met (%d)", label, status);
	EQ(p_open(peer2, 0, &req_a2, &res_a2), TNL_SHARING_VIOLATION);
	EQ(p_close(peer1, 0, res_a.handle, NULL), TNL_OK);
	if (status == TNL_OK)
		EQ(p_close(peer2, 0, res_b.handle, NULL), TNL_OK);
	/* Then the same for delete pending. */
	req_a = req(file_a, ACCESS_ALL, SHARE_ALL);
	EQ(p_open(peer1, 0, &req_a, &res_a), TNL_OK);
	EQ(p_set_delete(peer1, res_a.handle, 1), TNL_OK);
	status = p_open(peer2, 0, &req_b2, &res_b);
	if (stream_of_a) {
		EQ(status, TNL_DELETE_PENDING);
	} else {
		EXPECT(status == TNL_OK, "%s: delete pending met (%d)", label, status);
		EXPECT(info_of(&file_b, &file_info) == TNL_OK &&
		       !(file_info.flags & TNL_FILE_DELETE_PENDING),
		       "%s: the other file is delete pending", label);
	}
	EQ(p_open(peer2, 0, &req_a2, &res_a2), TNL_DELETE_PENDING);
	if (status == TNL_OK)
		EQ(p_close(peer2, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer1, 0, res_a.handle, &close_res), TNL_OK);
	/* The close hands over the unlink, and the finish follows it (S3.5). */
	EQ(close_res.flags, TNL_CLOSE_DELETE);
	EQ(p_close_finish(peer1, &file_a, close_res.delete_cookie), TNL_OK);
}

/* A grant on one is not broken by the other, and its break names it. */
static void lease_apart(const char *label, tnl_fileid file_a, tnl_fileid file_b,
			struct peer *peer1, struct peer *peer2)
{
	treq req_a = req(file_a, TNL_READ, SHARE_ALL), req_b = req(file_b, TNL_READ | TNL_WRITE,
								   SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_event event;
	int status;

	req_a.client = ckey(1);
	req_a.lease = lkey(1);
	req_a.want = CACHE_ALL;
	req_b.client = ckey(2);
	req_b.flags = TNL_OPEN_TRUNCATE | T_BREAK_HANDLE;
	EQ(p_open(peer1, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	status = p_open(peer2, 0, &req_b, &res_b);
	EXPECT(status == TNL_OK, "%s: a grant met (%d)", label, status);
	EXPECT(count_events(peer1, 200) == 0, "%s: a break crossed files", label);
	if (status == TNL_OK)
		EQ(p_close(peer2, 0, res_b.handle, NULL), TNL_OK);
	/* On its own file the open breaks the grant, and the event names the
	 * whole file id. */
	req_b.file = file_a;
	EQ(p_open(peer2, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer1, TNL_EV_BREAK, &event, 2000) && same_file(&event.file, &file_a),
	       "%s: the break does not name its file", label);
	EQ(p_close(peer1, 0, res_a.handle, NULL), TNL_OK);
	/* The retry, as a server makes it, ends the wait's hold (S4.11). */
	EQ(p_open(peer2, 0, &req_b, &res_b), TNL_OK);
	EQ(p_close(peer2, 0, res_b.handle, NULL), TNL_OK);
}

static int lock_cb(const tnl_lock_info *lock_info, void *arg)
{
	const tnl_fileid *file = arg;

	if (!same_file(&lock_info->file, file))
		return 1;
	return 0;
}

/* Locks of one do not conflict on the other, and each is listed with its
 * own file. */
static void lock_apart(const char *label, tnl_fileid file_a, tnl_fileid file_b,
		       struct peer *peer1, struct peer *peer2)
{
	treq req_a = req(file_a, TNL_READ | TNL_WRITE, SHARE_ALL), req_b = req_a;
	tnl_open_res res_a, res_b;
	tnl_lock_req lock_a, lock_b, test_lock = lk(0, 0, 100, TNL_LK_EXCL), conflict;
	int status;

	req_b.file = file_b;
	EQ(p_open(peer1, 0, &req_a, &res_a), TNL_OK);
	EQ(p_open(peer2, 0, &req_b, &res_b), TNL_OK);
	lock_a = lk(res_a.handle, 0, 100, TNL_LK_EXCL);
	lock_b = lk(res_b.handle, 0, 100, TNL_LK_EXCL);
	EQ(p_lock(peer1, &lock_a, NULL), TNL_OK);
	test_lock.owner = 12345;
	EQ(api_lock_test_file(ctx, &file_a, &test_lock, &conflict), TNL_LOCK_CONFLICT);
	status = api_lock_test_file(ctx, &file_b, &test_lock, &conflict);
	EXPECT(status == TNL_OK, "%s: a lock test met a lock (%d)", label, status);
	status = p_io_check(peer2, res_b.handle, res_b.handle, 0, 100, 1);
	EXPECT(status == TNL_OK, "%s: an I/O check met a lock (%d)", label, status);
	status = p_lock(peer2, &lock_b, NULL);
	EXPECT(status == TNL_OK, "%s: locks met (%d)", label, status);
	EQ(api.file_locks(ctx, &file_a, lock_cb, &file_a), TNL_OK);
	if (status == TNL_OK)
		EXPECT(api.file_locks(ctx, &file_b, lock_cb, &file_b) == TNL_OK,
		       "%s: a lock listed under another file", label);
	EQ(p_close(peer1, 0, res_a.handle, NULL), TNL_OK);
	EQ(p_close(peer2, 0, res_b.handle, NULL), TNL_OK);
}

/* An orphan of one, which is a durable open whose grant holds handle
 * caching (S6.2), is neither purged by the other's open nor given back for
 * it. A reconnect returns the orphan's own file in every field. */
static void orphan_apart(const char *label, tnl_fileid file_a, tnl_fileid file_b,
			 struct peer *peer2)
{
	struct peer *peer3 = start();
	uint32_t access = file_and_stream(file_a, file_b) ? TNL_READ | TNL_WRITE : SHARE_ALL;
	treq req_a = req(file_a, access, 0), req_b = req(file_b, access, 0);
	tnl_open_res res_a, res_b;
	tnl_reconnect_res reconnect_res;
	tnl_file_info file_info;
	tnl_key client = ckey(7);
	int status;

	if (peer3 == NULL)
		return;
	req_a.client = client;
	req_a.lease = lkey(7);
	req_a.want = CACHE_ALL;
	req_a.flags = TNL_OPEN_DURABLE;
	req_a.cookie = 99;
	EQ(p_open(peer3, 0, &req_a, &res_a), TNL_OK);
	peer_kill(peer3);
	EQ(ctx_orphans_until(ctx, &file_a, 1, 3000, 1), 1);
	memset(&res_b, 0, sizeof(res_b));
	status = p_open(peer2, 0, &req_b, &res_b);
	EXPECT(status == TNL_OK, "%s: an orphan met (%d)", label, status);
	EXPECT(info_of(&file_a, &file_info) == TNL_OK && file_info.orphans == 1,
	       "%s: another file's open purged the orphan", label);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	status = any_reconnect(ctx, &client, 99, &reconnect_res);
	EXPECT(status == TNL_OK && same_file(&reconnect_res.file, &file_a),
	       "%s: the reconnect gave another file (%d)", label, status);
	if (status == TNL_OK)
		EQ(api.close(ctx, reconnect_res.handle, NULL), TNL_OK);
	EQ(p_close(peer2, 0, res_b.handle, NULL), TNL_OK);
}

struct seen {
	tnl_fileid a, b;
	int na, nb, other;
};

static int file_cb(const tnl_file_list *file_list, void *arg)
{
	struct seen *counts = arg;

	if (same_file(&file_list->file, &counts->a))
		counts->na += (int)file_list->info.opens;
	else if (same_file(&file_list->file, &counts->b))
		counts->nb += (int)file_list->info.opens;
	else
		counts->other++;
	for (uint32_t i = 0; i < file_list->info.opens; i++)
		if (!same_file(&file_list->opens[i].file, &file_list->file))
			counts->other++;
	return 0;
}

static int open_cb(const tnl_open_info *open_info, void *arg)
{
	return same_file(&open_info->file, arg) ? 0 : 1;
}

/* Counts and listings keep them apart, with every field of each. */
static void info_apart(const char *label, tnl_fileid file_a, tnl_fileid file_b,
		       struct peer *peer1, struct peer *peer2)
{
	treq req_a = req(file_a, TNL_READ, SHARE_ALL), req_b = req(file_b, TNL_READ, SHARE_ALL);
	tnl_open_res res1, res2, res3;
	tnl_file_info info_a, info_b;
	struct seen counts = { .a = file_a, .b = file_b };

	EQ(p_open(peer1, 0, &req_a, &res1), TNL_OK);
	EQ(p_open(peer1, 0, &req_a, &res2), TNL_OK);
	EQ(p_open(peer2, 0, &req_b, &res3), TNL_OK);
	EQ(info_of(&file_a, &info_a), TNL_OK);
	EQ(info_of(&file_b, &info_b), TNL_OK);
	EXPECT(info_a.opens == 2 && info_b.opens == 1,
	       "%s: opens %u and %u, want 2 and 1", label, info_a.opens, info_b.opens);
	EXPECT(api.file_opens(ctx, &file_a, open_cb, &file_a) == TNL_OK &&
	       api.file_opens(ctx, &file_b, open_cb, &file_b) == TNL_OK,
	       "%s: an open listed under another file", label);
	EQ(api.forall(ctx, TNL_LIST_OPENS, NULL, file_cb, &counts), TNL_OK);
	EXPECT(counts.na == 2 && counts.nb == 1 && counts.other == 0,
	       "%s: the walk gave %d, %d and %d others", label, counts.na, counts.nb,
	       counts.other);
	EQ(p_close(peer2, 0, res3.handle, NULL), TNL_OK);
	EXPECT(info_of(&file_b, &info_b) == TNL_NOT_FOUND,
	       "%s: the other file kept state", label);
	EQ(p_close(peer1, 0, res1.handle, NULL), TNL_OK);
	EQ(p_close(peer1, 0, res2.handle, NULL), TNL_OK);
}

struct recs {
	tnl_fileid a, b;
	tnl_key k;
	int fa, fb, key, other;
};

static int rec_cb(const tnl_rec_info *rec_info, void *arg)
{
	struct recs *counts = arg;
	char value = rec_info->val.len == 1 ? *(const char *)rec_info->val.data : 0;

	if (rec_info->flags & TNL_REC_FILE) {
		counts->fa += same_file(&rec_info->file, &counts->a) && value == 'a';
		counts->fb += same_file(&rec_info->file, &counts->b) && value == 'b';
	} else {
		counts->key += rec_info->key.hi == counts->k.hi &&
			       rec_info->key.lo == counts->k.lo && value == 'k';
	}
	counts->other++;
	return 0;
}

/* Records keyed by each are two records, and neither is a tnl_key's. */
static void rec_apart(const char *label, tnl_fileid file_a, tnl_fileid file_b)
{
	struct recs counts = { .a = file_a, .b = file_b, .k = { file_a.fsid, file_a.ino } };
	char buf[8];
	uint32_t len;
	int status;

	if (api.rec_put_file == NULL || api.rec_get_file == NULL ||
	    api.rec_del_file == NULL) {
		fails++;
		fprintf(stderr, "  the library lacks the records of files\n");
		return;
	}
	EQ(api.rec_put_file(ctx, NS, &file_a, DATUM("a", 1), TNL_REC_CREATE), TNL_OK);
	status = api.rec_put_file(ctx, NS, &file_b, DATUM("b", 1), TNL_REC_CREATE);
	EXPECT(status == TNL_OK, "%s: records met (%d)", label, status);
	EQ(api.rec_put(ctx, NS, &counts.k, DATUM("k", 1), TNL_REC_CREATE), TNL_OK);
	len = sizeof(buf);
	EXPECT(api.rec_get_file(ctx, NS, &file_a, buf, &len) == TNL_OK && len == 1 &&
	       buf[0] == 'a', "%s: the record of a file changed", label);
	EQ(api.rec_forall(ctx, NS, NULL, rec_cb, &counts), TNL_OK);
	EXPECT(counts.fa == 1 && counts.fb == 1 && counts.key == 1 && counts.other == 3,
	       "%s: the walk gave %d, %d, %d of %d", label, counts.fa, counts.fb, counts.key,
	       counts.other);
	EQ(api.rec_del_file(ctx, NS, &file_a), TNL_OK);
	len = sizeof(buf);
	EXPECT(api.rec_get_file(ctx, NS, &file_b, buf, &len) == TNL_OK && len == 1 &&
	       buf[0] == 'b', "%s: a delete took another file's record", label);
	api.rec_del_file(ctx, NS, &file_b);
	EQ(api.rec_del(ctx, NS, &counts.k), TNL_OK);
}

static void apart(const char *label, tnl_fileid file_a, tnl_fileid file_b)
{
	struct peer *peer1 = start(), *peer2 = start();

	if (peer1 == NULL || peer2 == NULL)
		return;
	share_apart(label, file_a, file_b, peer1, peer2);
	lease_apart(label, file_a, file_b, peer1, peer2);
	lock_apart(label, file_a, file_b, peer1, peer2);
	info_apart(label, file_a, file_b, peer1, peer2);
	rec_apart(label, file_a, file_b);
	orphan_apart(label, file_a, file_b, peer2);
}

static int local(void)
{
	ctx = own_ctx(api.forall != NULL, "tnl_forall");
	return ctx != NULL;
}

/* An inode number used again differs only in gen, and must be another
 * file. */
void t_ident_recycled(void)
{
	tnl_fileid file_a = { .fsid = 0x00ab5eed0001ull, .ino = 77, .gen = 1 };
	tnl_fileid file_b = file_a;

	if (!local())
		return;
	file_b.gen = 2;
	apart("recycled inode", file_a, file_b);
	api.detach(ctx);
}

/* One ino on two filesystems, with gens that make fsid ^ gen equal, is two
 * files. */
void t_ident_fsid(void)
{
	tnl_fileid file_a = { .fsid = 0x00abcdef01234567ull, .ino = 77,
			      .gen = 0x89 };
	tnl_fileid file_b = { .fsid = 0x00abcdef01234567ull ^ 0x89 ^ 0x12,
			      .ino = 77, .gen = 0x12 };

	if (!local())
		return;
	apart("another fsid", file_a, file_b);
	api.detach(ctx);
}

/* A file and its streams stay apart, and so do a stream and the file whose
 * ino is its ino ^ stream. */
void t_ident_streams(void)
{
	tnl_fileid file = { .fsid = 0x00ab5eed0002ull, .ino = 78, .gen = 3 };
	tnl_fileid stream1 = file, stream2 = file, other_ino = file;

	if (!local())
		return;
	if (api.stream_hash == NULL) {
		fails++;
		fprintf(stderr, "  the library lacks tnl_stream_hash\n");
		return;
	}
	stream1.stream = api.stream_hash(DATUM("AFP_AfpInfo", 11));
	stream2.stream = api.stream_hash(DATUM("Zone.Identifier", 15));
	other_ino.ino = file.ino ^ stream1.stream;
	apart("a file and its stream", file, stream1);
	apart("two streams", stream1, stream2);
	apart("a stream and another ino", stream1, other_ino);
	api.detach(ctx);
}

/* tnl_stream_hash() is XXH3-64 with its default secret and a seed of 0
 * (S2.1). The vectors are what the C library's XXH3_64bits gives, and the
 * streams that servers meet most must hash to distinct values. The empty
 * name and a NULL one give 0, because the default data stream is the
 * file. crates/core/tests/keys.rs tests that a hash of 0 becomes
 * UINT64_MAX, since no name is known to hash to 0. */
void t_stream_hash(void)
{
	static const struct {
		const char *s;
		uint32_t len;
		uint64_t id;
	} vectors[] = {
		{ "", 0, 0 },
		{ "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e",
		  15, 0x55ecedc2b87bb042ull },
		{ "123456789", 9, 0x72dcb18b67a17dffull },
		{ "AFP_AfpInfo", 11, 0xadc718188c62479bull },
		{ "AFP_Resource", 12, 0xebd059e370064579ull },
		{ "Zone.Identifier", 15, 0x9db9d116f47e9edfull },
	};
	static const char *const common[] = {
		"AFP_AfpInfo", "AFP_Resource", "Zone.Identifier", "SmartScreen",
		"encryptable", "com.apple.quarantine",
		"com.apple.metadata:_kMDItemUserTags", "com.apple.FinderInfo",
		"com.apple.ResourceFork", "\x05" "SummaryInformation",
		"\x05" "DocumentSummaryInformation", "OECustomProperty",
		"{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}", "Thumbs.db",
		"favicon", "MsoDataStore",
		"{59828bbb-3f72-4c1b-a420-b51ad66eb5d3}.XPS",
	};
	enum { COUNT = sizeof(common) / sizeof(common[0]) };
	uint64_t hashes[COUNT];

	if (api.stream_hash == NULL) {
		fails++;
		fprintf(stderr, "  the library lacks tnl_stream_hash\n");
		return;
	}
	for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++)
		EXPECT(api.stream_hash(DATUM(vectors[i].s, vectors[i].len)) == vectors[i].id,
		       "vector %zu: %#llx, want %#llx", i,
		       (unsigned long long)api.stream_hash(
			       DATUM(vectors[i].s, vectors[i].len)),
		       (unsigned long long)vectors[i].id);
	EXPECT(api.stream_hash(DATUM(NULL, 5)) == 0,
	       "a NULL name is not the file itself");
	for (size_t i = 0; i < COUNT; i++) {
		hashes[i] = api.stream_hash(DATUM(common[i], strlen(common[i])));
		EXPECT(hashes[i] != 0, "%s hashes to 0", common[i]);
		for (size_t j = 0; j < i; j++)
			EXPECT(hashes[i] != hashes[j], "%s and %s collide", common[i],
			       common[j]);
	}
}

/* S3.4 step 2 (MS-FSA 2.1.5.1.2.1): deleting stream 0 deletes the file.
 * So a DELETE open of stream 0 conflicts in both directions with an open
 * of another stream that does not share delete. */
void t_stream_delete(void)
{
	tnl_fileid file = { .fsid = 0x00ab5eed0005ull, .ino = 81, .gen = 6 };
	tnl_fileid stream_s = file, stream_t = file;
	treq req_stream, req_delete = req(file, TNL_DELETE, SHARE_ALL);
	tnl_open_res res_stream, res_delete;
	struct peer *peer1 = start(), *peer2 = start();

	if (peer1 == NULL || peer2 == NULL || api.stream_hash == NULL)
		return;
	stream_s.stream = api.stream_hash(DATUM("s", 1));
	stream_t.stream = api.stream_hash(DATUM("t", 1));
	req_stream = req(stream_s, TNL_READ, TNL_READ);
	EQ(p_open(peer1, 0, &req_stream, &res_stream), TNL_OK);
	EQ(p_open(peer2, 0, &req_delete, &res_delete), TNL_SHARING_VIOLATION);
	EQ(p_close(peer1, 0, res_stream.handle, NULL), TNL_OK);
	req_stream.share = SHARE_ALL;
	EQ(p_open(peer1, 0, &req_stream, &res_stream), TNL_OK);
	EQ(p_open(peer2, 0, &req_delete, &res_delete), TNL_OK);
	req_stream = req(stream_t, TNL_READ, TNL_READ);
	EQ(p_open(peer1, 0, &req_stream, &res_stream), TNL_SHARING_VIOLATION);
	req_stream.share = SHARE_ALL;
	EQ(p_open(peer1, 0, &req_stream, &res_stream), TNL_OK);
}

/* S2.1: every call that takes an id refuses one whose pad is not 0 rather
 * than take it for another file, and records nothing. */
void t_ident_pad(void)
{
	tnl_fileid file = { .fsid = 0x00ab5eed0004ull, .ino = 80, .gen = 5 };
	tnl_key key = { 1, 2 };
	tnl_lock_req lock = { .len = 1, .kind = TNL_LOCK_WINDOWS };
	treq suite_req;
	tnl_open_req typed_req;
	tnl_open_res res;
	tnl_file_info file_info;
	char buf[8];
	uint32_t len = sizeof(buf);

	if (!local())
		return;
	if (api.rec_put_file == NULL || api.file_opens == NULL) {
		fails++;
		fprintf(stderr, "  the library lacks the file-keyed calls\n");
		api.detach(ctx);
		return;
	}
	file.pad = 1;
	suite_req = req(file, TNL_READ, SHARE_ALL);
	typed_req = to_req(&suite_req);
	EQ(api.open(ctx, &typed_req, &res), TNL_INVALID);
	EQ(res.handle, 0);
	EQ(api.break_ack(ctx, &file, TNL_KIND_SMB2, &key, &key, 0), TNL_INVALID);
	EQ(api.grant_release(ctx, &file, &key, &key, 0), TNL_INVALID);
	EQ(api.lock_test_file(ctx, &file, &lock, NULL), TNL_INVALID);
	EQ(info_of(&file, &file_info), TNL_INVALID);
	EQ(api.rec_put_file(ctx, 1, &file, DATUM("v", 1), 0), TNL_INVALID);
	EQ(api.rec_get_file(ctx, 1, &file, buf, &len), TNL_INVALID);
	EQ(api.rec_del_file(ctx, 1, &file), TNL_INVALID);
	EQ(api.file_opens(ctx, &file, open_cb, &file), TNL_INVALID);
	EQ(api.file_locks(ctx, &file, lock_cb, &file), TNL_INVALID);
	file.pad = 0;
	EQ(info_of(&file, &file_info), TNL_NOT_FOUND);
	len = sizeof(buf);
	EQ(api.rec_get_file(ctx, 1, &file, buf, &len), TNL_NOT_FOUND);
	api.detach(ctx);
}

/* The opens of a file's streams, live and orphan, show on the file itself
 * whether or not it has opens of its own. They never show on another
 * gen's file. */
void t_stream_opens(void)
{
	tnl_fileid file = { .fsid = 0x00ab5eed0003ull, .ino = 79, .gen = 4 };
	tnl_fileid stream1 = file, stream2 = file, old = file;
	treq req_file = req(file, TNL_READ, SHARE_ALL), req_stream1 = req(stream1, TNL_READ,
									  SHARE_ALL), req_stream2;
	tnl_open_res res_file, res1, res2, res3;
	tnl_file_info file_info;
	struct peer *peer1, *peer2;

	if (!local())
		return;
	peer1 = start();
	peer2 = start();
	if (peer1 == NULL || peer2 == NULL)
		return;
	if (api.stream_hash == NULL) {
		fails++;
		fprintf(stderr, "  the library lacks tnl_stream_hash\n");
		return;
	}
	stream1.stream = api.stream_hash(DATUM("AFP_AfpInfo", 11));
	stream2.stream = api.stream_hash(DATUM("AFP_Resource", 12));
	old.gen = 3;
	req_stream1.file = stream1;
	req_stream2 = req(stream2, TNL_READ, SHARE_ALL);
	EQ(p_open(peer1, 0, &req_file, &res_file), TNL_OK);
	EQ(info_of(&file, &file_info), TNL_OK);
	EQ(file_info.stream_opens, 0);
	EQ(p_open(peer1, 0, &req_stream1, &res1), TNL_OK);
	EQ(p_open(peer1, 0, &req_stream1, &res2), TNL_OK);
	req_stream2.client = ckey(5);
	req_stream2.lease = lkey(5);
	req_stream2.want = CACHE_READ_HANDLE;
	req_stream2.flags = TNL_OPEN_DURABLE;
	req_stream2.cookie = 55;
	EQ(p_open(peer2, 0, &req_stream2, &res3), TNL_OK);
	EQ(info_of(&file, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	EQ(file_info.stream_opens, 3);
	/* A stream counts only its own opens. */
	EQ(info_of(&stream1, &file_info), TNL_OK);
	EQ(file_info.opens, 2);
	EQ(file_info.stream_opens, 0);
	EXPECT(info_of(&old, &file_info) == TNL_NOT_FOUND,
	       "another gen's file has state");
	/* An orphan of a stream counts. */
	peer_kill(peer2);
	EQ(ctx_orphans_until(ctx, &stream2, 1, 3000, 1), 1);
	EQ(info_of(&file, &file_info), TNL_OK);
	EQ(file_info.stream_opens, 3);
	/* The stream opens count when the file has no opens of its own. */
	EQ(p_close(peer1, 0, res_file.handle, NULL), TNL_OK);
	EQ(info_of(&file, &file_info), TNL_OK);
	EQ(file_info.opens, 0);
	EQ(file_info.stream_opens, 3);
	EQ(p_close(peer1, 0, res1.handle, NULL), TNL_OK);
	EQ(p_close(peer1, 0, res2.handle, NULL), TNL_OK);
	EQ(any_purge_orphan(ctx, &req_stream2.client, 55), TNL_OK);
	EQ(info_of(&file, &file_info), TNL_NOT_FOUND);
	api.detach(ctx);
}
