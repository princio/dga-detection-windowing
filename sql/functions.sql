-- The views, indexes and functions behind the hourly windows, from the database
-- schema (28 October 2025). message3 is in messages.sql; pcap, dn, whitelist1,
-- dn_nn_all and dac_dn_m3 must already exist. The views are created empty:
-- refresh them before use.

CREATE MATERIALIZED VIEW public.bigdn_m3_2 AS
 SELECT dn.id,
    dn.dn,
    dn.regex_check,
    dn.psltrie_rcode,
    dn_nn_all.eps1,
    dn_nn_all.eps2,
    dn_nn_all.eps3,
    dn_nn_all.eps4,
    dn_nn_all.logit1,
    dn_nn_all.logit2,
    dn_nn_all.logit3,
    dn_nn_all.logit4,
    w1.id AS wl_id,
    w1.rank_dn AS wl_rank_dn,
    w1.rank_bdn AS wl_rank_bdn,
    ddm3.count_m3,
    ddm3.dac_ids,
    ddm3.malware_ids AS dac_malware_ids,
    ddm3.families AS dac_families,
    ddm3.count_tsnull AS dac_count_tsnull,
    ddm3.count_between AS dac_count_between,
    ddm3.count_notbetween AS dac_count_notbetween
   FROM (((public.dac_dn_m3 ddm3
     JOIN public.dn ON ((dn.id = ddm3.dn_id)))
     JOIN public.dn_nn_all ON ((dn_nn_all.dn_id = ddm3.dn_id)))
     LEFT JOIN public.whitelist1 w1 ON ((ddm3.dn_id = w1.dn_id)))
  WITH NO DATA;

CREATE MATERIALIZED VIEW public.bigdn_m3_3 AS
 SELECT dn.id,
    dn.dn,
    dn.regex_check,
    dn.psltrie_rcode,
    dn_nn_all.eps1,
    dn_nn_all.eps2,
    dn_nn_all.eps3,
    dn_nn_all.eps4,
    (dn_nn_all.eps1 >= (0.5)::double precision) AS p1,
    (dn_nn_all.eps2 >= (0.5)::double precision) AS p2,
    (dn_nn_all.eps3 >= (0.5)::double precision) AS p3,
    (dn_nn_all.eps4 >= (0.5)::double precision) AS p4,
    dn_nn_all.logit1,
    dn_nn_all.logit2,
    dn_nn_all.logit3,
    dn_nn_all.logit4,
    w1.id AS wl_id,
    w1.rank_dn AS wl_rank_dn,
    w1.rank_bdn AS wl_rank_bdn,
    ddm3.count_m3,
    ddm3.dac_ids,
    ddm3.malware_ids AS dac_malware_ids,
    ddm3.families AS dac_families,
        CASE
            WHEN ((cardinality(ddm3.families) > 0) AND (ddm3.count_between > 0)) THEN ddm3.families[1]
            ELSE 'healthy'::text
        END AS dac_family_rank1,
    ddm3.count_tsnull AS dac_count_tsnull,
    ddm3.count_between AS dac_count_between,
    ddm3.count_notbetween AS dac_count_notbetween
   FROM (((public.dac_dn_m3 ddm3
     JOIN public.dn ON ((dn.id = ddm3.dn_id)))
     JOIN public.dn_nn_all ON ((dn_nn_all.dn_id = ddm3.dn_id)))
     LEFT JOIN public.whitelist1 w1 ON ((ddm3.dn_id = w1.dn_id)))
  WITH NO DATA;

CREATE MATERIALIZED VIEW public.m3_rn AS
 SELECT id,
    pcap_id,
    seconds,
    row_number() OVER (PARTITION BY dn_id ORDER BY ts) AS rn,
    row_number() OVER (PARTITION BY dn_id, is_r ORDER BY ts) AS rn_qr,
    row_number() OVER (PARTITION BY dn_id, is_r, rcode ORDER BY ts) AS rn_qr_rcode,
    row_number() OVER (PARTITION BY dn_id,
        CASE
            WHEN is_r THEN macdst
            ELSE macsrc
        END ORDER BY ts) AS rn_mac,
    row_number() OVER (PARTITION BY dn_id,
        CASE
            WHEN is_r THEN macdst
            ELSE macsrc
        END, is_r ORDER BY ts) AS rn_mac_qr,
    row_number() OVER (PARTITION BY dn_id,
        CASE
            WHEN is_r THEN macdst
            ELSE macsrc
        END, is_r, rcode ORDER BY ts) AS rn_mac_qr_rcode
   FROM public.message3 m2
  WITH NO DATA;

CREATE MATERIALIZED VIEW public.m3_dn_hour AS
 SELECT DISTINCT ON (hour, dn_id) id,
    pcap_id,
    ts,
    seconds,
    fn,
    fn_req,
    dn_id,
    qcode,
    is_r,
    rcode,
    macsrc,
    macdst,
    src,
    dst,
    day,
    hour
   FROM public.message3 m
  WITH NO DATA;

CREATE INDEX bigdn_m3_2_id_idx ON public.bigdn_m3_2 USING btree (id);
CREATE INDEX bigdn_m3_3_id_idx ON public.bigdn_m3_3 USING btree (id);
CREATE INDEX bigdn_m3_3_id_regex_check_eps1_p1_logit1_dac_family_rank1_idx ON public.bigdn_m3_3 USING btree (id) INCLUDE (regex_check, eps1, p1, logit1, dac_family_rank1);
CREATE INDEX bigdn_m3_3_idrank_regex_check_eps1_p1_logit1_dac_family_rank1_i ON public.bigdn_m3_3 USING btree (id, dac_family_rank1) INCLUDE (regex_check, eps1, p1, logit1, dac_family_rank1);
CREATE INDEX m3_dn_hour_dn_id_idx ON public.m3_dn_hour USING btree (dn_id);
CREATE INDEX m3_dn_hour_hour_idx ON public.m3_dn_hour USING btree (hour);
CREATE INDEX m3_rn_id_rn_rn_qr_rcode_rn_mac_qr_rcode_rn_mac_idx ON public.m3_rn USING btree (id) INCLUDE (rn, rn_qr_rcode, rn_mac_qr_rcode, rn_mac);
CREATE INDEX m3_rn_pcap_id_id_idx ON public.m3_rn USING btree (pcap_id, id);

CREATE FUNCTION public.get_window_all2(pday integer, window_length integer, idxwindow integer) RETURNS TABLE(id bigint, seconds double precision, pcap_id bigint, dn_id bigint, day integer, rn bigint, rn_qr bigint, rn_qr_rcode bigint, rn_mac bigint, rn_mac_qr bigint, rn_mac_qr_rcode bigint, dac_family text, rcode integer, mac text, ip text, dac_rank integer, wl_rank integer, dn_rank integer, eps1 double precision, eps2 double precision, eps3 double precision, eps4 double precision, lambda1 double precision, lambda2 double precision, lambda3 double precision, lambda4 double precision)
    LANGUAGE plpgsql
    AS $_$
DECLARE
    query TEXT;
BEGIN
    -- Costruisci la query dinamicamente
    query := format($f$
	with w as (
	SELECT
			-- pcap.day,
			rn.rn,
			rn.rn_qr,
			rn.rn_qr_rcode,
			rn.rn_mac,
			rn.rn_mac_qr,
			rn.rn_mac_qr_rcode,
			w.*
		FROM
			message3_it2016_%s W
			JOIN M3_RN RN ON W.ID = RN.ID
			AND W.PCAP_ID = RN.PCAP_ID
			JOIN PCAP ON W.PCAP_ID = PCAP.ID
		WHERE
			FLOOR(W.SECONDS / %s) = %s
	)
	SELECT
		m2.id,
	    m2.seconds,
	    m2.pcap_id,
	    m2.dn_id,
		m2.day,
		m2.rn,
		m2.rn_qr,
		m2.rn_qr_rcode,
		m2.rn_mac,
		m2.rn_mac_qr,
		m2.rn_mac_qr_rcode,
		CASE
			WHEN cardinality(bigdn_m3.dac_families) > 0 THEN bigdn_m3.dac_families[1]
			ELSE NULL::text
		END AS dac_family,
		CASE
			WHEN m2.is_r THEN m2.rcode
			ELSE NULL::integer
		END AS rcode,
		CASE
			WHEN m2.is_r THEN m2.macdst
			ELSE m2.macsrc
		END AS mac,
		CASE
			WHEN m2.is_r THEN m2.dst
			ELSE m2.src
		END AS ip,
		CASE
			WHEN cardinality(bigdn_m3.dac_ids) > 0 THEN
			CASE
				WHEN bigdn_m3.dac_count_between > 0 THEN 1
				ELSE 2
			END
			ELSE 3
		END AS dac_rank,
		CASE
			WHEN bigdn_m3.wl_id IS NOT NULL THEN
			CASE
				WHEN bigdn_m3.wl_rank_bdn IS NOT NULL THEN
				CASE
					WHEN bigdn_m3.wl_rank_bdn < 1000 THEN 1
					WHEN bigdn_m3.wl_rank_bdn < 10000 THEN 2
					WHEN bigdn_m3.wl_rank_bdn < 100000 THEN 3
					ELSE 4
				END
				ELSE 5
			END
			ELSE 6
		END AS wl_rank,
		CASE
			WHEN bigdn_m3.regex_check THEN 1
			WHEN bigdn_m3.psltrie_rcode >= 0 THEN 2
			ELSE 3
		END AS dn_rank,
	bigdn_m3.eps1,
	bigdn_m3.eps2,
	bigdn_m3.eps3,
	bigdn_m3.eps4,
	bigdn_m3.logit1 AS lambda1,
	bigdn_m3.logit2 AS lambda2,
	bigdn_m3.logit3 AS lambda3,
	bigdn_m3.logit4 AS lambda4
   FROM w m2
	 JOIN bigdn_m3_2 bigdn_m3 ON m2.dn_id = bigdn_m3.id 
	
    $f$, pday, window_length, idxwindow);

	RAISE NOTICE '%s', query;

    -- Esegui la query dinamicamente
    RETURN QUERY EXECUTE query;
END;
$_$;

CREATE FUNCTION public.get_metrics(eps1 text, idxwindow integer, window_length integer, table_name text) RETURNS TABLE(seconds integer, "num DAC_RANK=1" bigint, "num DAC_RANK>=2" bigint, qr bigint, q bigint, nx bigint, qr_p1 bigint, q_p1 bigint, nx_p1 bigint, "num DN" bigint, "avg DN/QR" numeric, "avg DN/Q" numeric, "avg DN/NX" numeric, "std DN/QR" numeric, "std DN/Q" numeric, "std DN/NX" numeric, "max DN/QR" bigint, "max DN/Q" bigint, "max DN/NX" bigint)
    LANGUAGE plpgsql
    AS $_$
DECLARE
    query TEXT;
BEGIN
    -- Costruisci la query dinamicamente
    query := format($f$
        WITH
        W AS (
            SELECT * 
            FROM %I 
            WHERE FLOOR(SECONDS / %s) = %s
        ),
        W_DN AS (
            SELECT
                COUNT(*) AS QR,
                SUM((RCODE IS NULL)::INT) AS Q,
                SUM((RCODE = 3)::INT) AS NX
            FROM W
            GROUP BY DN_ID
        ),
        W_DN_DESCRIBE AS (
            SELECT
                COUNT(*) AS "num DN",
                AVG(QR) AS "avg DN/QR",
                AVG(Q) AS "avg DN/Q",
                AVG(NX) AS "avg DN/NX",
                STDDEV(QR) AS "std DN/QR",
                STDDEV(Q) AS "std DN/Q",
                STDDEV(NX) AS "std DN/NX",
                MAX(QR) AS "max DN/QR",
                MAX(Q) AS "max DN/Q",
                MAX(NX) AS "max DN/NX"
            FROM W_DN
        ),
        METRICS AS (
            SELECT
				CEIL(MAX(SECONDS) - MIN(SECONDS))::int AS "seconds",
                COUNT(*) FILTER (WHERE DAC_RANK = 1) AS "num DAC_RANK=1",
                COUNT(*) FILTER (WHERE DAC_RANK <= 2) AS "num DAC_RANK>=2",
                COUNT(*) AS QR,
                COUNT(*) FILTER (WHERE RCODE IS NULL) AS Q,
                COUNT(*) FILTER (WHERE RCODE = 3 AND %s >= 0.5) AS NX,
                COUNT(*) FILTER (WHERE %s >= 0.5) AS QR_P1,
                COUNT(*) FILTER (WHERE RCODE IS NULL AND %s >= 0.5) AS Q_P1,
                COUNT(*) FILTER (WHERE RCODE = 3 AND %s >= 0.5) AS NX_P1
            FROM W
        )
        SELECT *
        FROM METRICS
        JOIN W_DN_DESCRIBE ON TRUE
    $f$, table_name, window_length, idxwindow, eps1, eps1, eps1, eps1);

    -- Esegui la query dinamicamente
    RETURN QUERY EXECUTE query;
END;
$_$;

CREATE FUNCTION public.get_hourdn_statistics(dac_family_p text, hour_p integer) RETURNS TABLE(dac_family text, hour integer, dn_count bigint, dn_notvalid_count bigint, dn_ok_count bigint, dn_nxd_count bigint, dn_nxd_notvalid_count bigint, p1_dn_count bigint, p1_dn_notvalid_count bigint, p1_dn_ok_count bigint, p1_dn_nxd_count bigint, p1_dn_nxd_notvalid_count bigint)
    LANGUAGE plpgsql
    AS $_$
BEGIN
    RETURN QUERY EXECUTE FORMAT($f$
        SELECT
			%L as "dac_family",
            "hour",
            COUNT(*) AS DN,
            COUNT(*) FILTER (WHERE NOT DN.REGEX_CHECK) AS DN_NOTVALID,
            COUNT(*) FILTER (WHERE RCODE = 0) AS DN_OK,
            COUNT(*) FILTER (WHERE RCODE = 3) AS DN_NXD,
            COUNT(*) FILTER (WHERE RCODE = 3 AND NOT DN.REGEX_CHECK) AS DN_NXD_NOTVALID,
            COUNT(*) FILTER (WHERE P1) AS P1_DN,
            COUNT(*) FILTER (WHERE NOT DN.REGEX_CHECK AND P1) AS P1_DN_NOTVALID,
            COUNT(*) FILTER (WHERE RCODE = 0 AND P1) AS P1_DN_OK,
            COUNT(*) FILTER (WHERE RCODE = 3 AND P1) AS P1_DN_NXD,
            COUNT(*) FILTER (WHERE RCODE = 3 AND NOT DN.REGEX_CHECK AND P1) AS P1_DN_NXD_NOTVALID
        FROM
            (SELECT * FROM M3_DN_HOUR WHERE "hour"=%s) M
            JOIN BIGDN_M3_3 DN ON M.DN_ID = DN.ID AND DAC_FAMILY_RANK1 = ANY ('{healthy, %s}')
        GROUP BY "hour"
    $f$, dac_family_p, hour_p, dac_family_p);
	RAISE NOTICE $f$
        SELECT
			'%' as "dac_family",
            "hour",
            COUNT(*) AS DN,
            COUNT(*) FILTER (WHERE NOT DN.REGEX_CHECK) AS DN_NOTVALID,
            COUNT(*) FILTER (WHERE RCODE = 0) AS DN_OK,
            COUNT(*) FILTER (WHERE RCODE = 3) AS DN_NXD,
            COUNT(*) FILTER (WHERE RCODE = 3 AND NOT DN.REGEX_CHECK) AS DN_NXD_NOTVALID
        FROM
            (SELECT * FROM M3_DN_HOUR WHERE "hour"=%) M
            JOIN BIGDN_M3_3 DN ON M.DN_ID = DN.ID AND DAC_FAMILY_RANK1 = ANY ('{healthy, %}')
        GROUP BY "hour"
    $f$, dac_family_p, hour_p, dac_family_p;
END;
$_$;
