/*
 * Copyright (c) 2021-2025 Kingsrook, LLC
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * QQQ - Low-code Application Framework for Engineers.
 * Copyright (C) 2021-2025.  Kingsrook, LLC
 * 651 N Broad St Ste 205 # 6917 | Middletown DE 19709 | United States
 * contact@kingsrook.com
 * https://github.com/Kingsrook/
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.kingsrook.qbits.wormaudit;


import java.io.InputStream;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import com.kingsrook.qbits.wormaudit.chain.AuditStore;
import com.kingsrook.qbits.wormaudit.chain.WormAuditChainer;
import com.kingsrook.qbits.wormaudit.ddl.WormAuditDdl;
import com.kingsrook.qbits.wormaudit.export.ExportFiles;
import com.kingsrook.qbits.wormaudit.export.SealedExportVerifier;
import com.kingsrook.qbits.wormaudit.export.SealedExporter;
import com.kingsrook.qbits.wormaudit.model.WormAuditTables;
import com.kingsrook.qbits.wormaudit.processes.VerificationRuns;
import com.kingsrook.qbits.wormaudit.verify.VerificationResult;
import com.kingsrook.qbits.wormaudit.verify.WormAuditVerifier;
import com.kingsrook.qqq.backend.core.actions.QBackendTransaction;
import com.kingsrook.qqq.backend.core.actions.tables.QueryAction;
import com.kingsrook.qqq.backend.core.actions.tables.UpdateAction;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.model.actions.tables.QInputSource;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QQueryFilter;
import com.kingsrook.qqq.backend.core.model.actions.tables.query.QueryInput;
import com.kingsrook.qqq.backend.core.model.actions.tables.update.UpdateInput;
import com.kingsrook.qqq.backend.core.model.data.QRecord;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.tables.QTableMetaData;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.module.rdbms.model.metadata.RDBMSTableBackendDetails;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import static com.kingsrook.qbits.wormaudit.TableStandardDatesTest.SEALED;
import static com.kingsrook.qbits.wormaudit.TableStandardDatesTest.build;
import static com.kingsrook.qbits.wormaudit.TableStandardDatesTest.declared;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.STORE;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.audit;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.detail;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.lookups;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


/*******************************************************************************
 ** The standard row dates through the shipped PostgreSQL script (worm-audit:14),
 ** with every write-once guard in place.
 **
 ** The migration runs against a chain, checkpoints and a sealed export written by
 ** the previous release's statements. It rewrites no table and updates no
 ** write-once row; the evidence columns are the same bytes afterwards; the chain
 ** verifies, also once both releases have appended to it; and the export of a
 ** range is the same bytes before and after.
 **
 ** Every writer then sets both dates in the statement it already runs: the
 ** application's inserts, the coverage trigger and the purge function.
 *******************************************************************************/
@ExtendWith(RequiresDockerCondition.class)
@Testcontainers
class TableStandardDatesPostgresTest
{
   @Container
   static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

   static final List<String> WRITE_ONCE = WormAuditTables.ALL.stream().filter(table -> !WormAuditTables.SETTINGS.equals(table)).toList();

   WormAuditQBitConfig config;
   QInstance current;
   QInstance previous;
   String script;
   String previousScript;



   /*******************************************************************************
    ** The schema owner (the role that runs migrations).
    *******************************************************************************/
   Connection owner() throws SQLException
   {
      return (DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword()));
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   void sql(Connection connection, String sql) throws SQLException
   {
      try(var statement = connection.createStatement())
      {
         statement.execute(sql);
      }
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   String text(Connection connection, String sql) throws SQLException
   {
      try(var statement = connection.createStatement(); var result = statement.executeQuery(sql))
      {
         result.next();
         return (result.getString(1));
      }
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   long count(Connection connection, String sql) throws SQLException
   {
      return (Long.parseLong(text(connection, sql)));
   }



   /*******************************************************************************
    ** Every column but the two row dates, of every row, as text.
    *******************************************************************************/
   Map<String, String> evidence(Connection connection) throws SQLException
   {
      Map<String, String> rows = new LinkedHashMap<>();
      for(String table : WormAuditTables.ALL)
      {
         String row = "(to_jsonb(t) - 'create_date' - 'modify_date')::text";
         rows.put(table, text(connection, "SELECT coalesce(string_agg(" + row + ", ';' ORDER BY " + row + "), '') FROM " + table + " t"));
      }
      return (rows);
   }



   /*******************************************************************************
    ** Both row dates of every row, as text.
    *******************************************************************************/
   Map<String, String> rowDates(Connection connection) throws SQLException
   {
      Map<String, String> rows = new LinkedHashMap<>();
      for(String table : WormAuditTables.ALL)
      {
         String row = "((to_jsonb(t) - 'create_date' - 'modify_date')::text || t.create_date || t.modify_date)";
         rows.put(table, text(connection, "SELECT coalesce(string_agg(" + row + ", ';' ORDER BY " + row + "), '') FROM " + table + " t"));
      }
      return (rows);
   }



   /*******************************************************************************
    **
    *******************************************************************************/
   void use(QInstance instance)
   {
      QContext.init(instance, new QSession());
   }



   /*******************************************************************************
    ** Append a verification record through the qbit's own writer. This fixture's
    ** PostgreSQL strategy binds every NULL as text, which a bigint column refuses,
    ** so the record names an export, a link and an audit (a passing run has none).
    *******************************************************************************/
   void verificationRecord(long exportId) throws Exception
   {
      VerificationResult result = new VerificationResult();
      result.scope(1, 1L, 1L);
      result.add(1L, 1L, "fixture: a record with every id set");
      VerificationRuns.save(result, "USER", exportId);
   }



   /*******************************************************************************
    ** What verifying a sealed export checks: read the sealed versions back and
    ** inspect them against the live rows. (The verifier's own entry point also
    ** saves a passing record, which this fixture's strategy cannot bind.)
    *******************************************************************************/
   List<VerificationResult.Break> inspect(SealedExportTest.MemorySealedStore storage, QRecord export) throws Exception
   {
      try(ExportFiles files = new ExportFiles(); QBackendTransaction transaction = QBackendTransaction.openFor(new QueryInput(WormAuditTables.CHAIN)))
      {
         Map<String, Object> versions = ExportFiles.parse(export.getValueString("object_versions").getBytes(StandardCharsets.UTF_8));
         for(String name : ExportFiles.NAMES)
         {
            try(InputStream sealed = storage.getVersion(export.getValueString("object_prefix") + name, (String) versions.get(name)))
            {
               Files.copy(sealed, files.file(name));
            }
         }
         var report = new SealedExportVerifier(config, storage).inspect(files, export, new AuditStore(transaction));
         assertThat(report.result().getLinksChecked()).as("links inspected in export " + export.getValueLong("id"))
            .isEqualTo(export.getValueLong("to_link_id") - export.getValueLong("from_link_id") + 1);
         return (report.result().getBreaks());
      }
   }



   /*******************************************************************************
    ** Core tables only. Both releases' metadata is produced before the sidecar
    ** tables exist, as a host does at startup.
    *******************************************************************************/
   @BeforeEach
   void database() throws Exception
   {
      config = ChainVerificationTest.signed().withSettleHorizonSeconds(0);
      try(var connection = owner())
      {
         sql(connection, "DROP SCHEMA public CASCADE; CREATE SCHEMA public; GRANT USAGE ON SCHEMA public TO PUBLIC");
         sql(connection, "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='app') THEN CREATE ROLE app LOGIN PASSWORD 'fixture'; END IF; END $$");
         previous = TableStandardDatesTest.previousRelease(RdbmsTestSupport.instance(POSTGRES.getJdbcUrl(), "app", "fixture", config, true));
         current = RdbmsTestSupport.instance(POSTGRES.getJdbcUrl(), "app", "fixture", config, true);
         RdbmsTestSupport.createTables(connection, current, true);
      }
      script = WormAuditDdl.postgres(config);
      previousScript = script.substring(0, script.indexOf("-- changeset worm-audit:14"));
      assertThat(previousScript).as("the script as the previous release shipped it").contains("-- changeset worm-audit:13").doesNotContain("create_date timestamptz");
   }



   /*******************************************************************************
    ** The shipped script gives every declared table both columns.
    *******************************************************************************/
   @Test
   void theShippedSchemaCreatesBothColumnsOnEveryDeclaredTable() throws Exception
   {
      try(var connection = owner())
      {
         sql(connection, script);
         for(QTableMetaData table : declared(current))
         {
            String physical = ((RDBMSTableBackendDetails) table.getBackendDetails()).getTableName();
            for(String field : List.of(WormAuditTables.CREATE_DATE, WormAuditTables.MODIFY_DATE))
            {
               String column = table.getField(field).getBackendName();
               assertThat(text(connection, "SELECT coalesce(max(data_type || ' ' || is_nullable || ' ' || column_default), 'missing') FROM information_schema.columns"
                  + " WHERE table_schema='public' AND table_name='" + physical + "' AND column_name='" + column + "'"))
                  .as(physical + "." + column).isEqualTo("timestamp with time zone NO now()");
            }
         }
      }
   }



   /*******************************************************************************
    ** A chain, its checkpoints and a sealed export written before the columns
    ** existed are untouched by the migration, and everything still verifies.
    *******************************************************************************/
   @Test
   void theMigrationLeavesTheChainItsCheckpointsAndItsExportsAsTheyWere() throws Exception
   {
      var storage = new SealedExportTest.MemorySealedStore();
      try(var connection = owner())
      {
         //////////////////////////////////////////////////////////////////////////
         // the previous release: its schema, and its statements (no row dates) //
         //////////////////////////////////////////////////////////////////////////
         sql(connection, previousScript);
         use(previous);
         lookups();
         audit(1);
         detail(1, 1);
         audit(2);
         assertThat(new WormAuditChainer(config).chainOnce().links()).isEqualTo(2);
         QRecord sealedBefore = new SealedExporter(config, storage).run("USER", SEALED).row();
         assertThat(sealedBefore).as("the previous release seals links 1 and 2").isNotNull();
         audit(3);
         detail(2, 3);
         assertThat(new WormAuditChainer(config).chainOnce().links()).isEqualTo(1);
         assertThat(new WormAuditVerifier(config).verify().getBreaks()).isEmpty();
         verificationRecord(sealedBefore.getValueLong("id"));
         Map<String, byte[]> builtBefore = build(config, SEALED.plusSeconds(86400));
         Map<String, String> evidenceBefore = evidence(connection);
         assertThat(evidenceBefore.get(WormAuditTables.CHAIN)).contains("link_hash");
         assertThat(evidenceBefore.get(WormAuditTables.CHECKPOINT)).contains("signature");
         assertThat(evidenceBefore.get(WormAuditTables.EXPORT)).contains("manifest_sha256");
         assertThat(evidenceBefore.get(WormAuditTables.VERIFICATION)).contains("finished_at");
         Map<String, String> filesBefore = new LinkedHashMap<>();
         for(String table : WRITE_ONCE)
         {
            filesBefore.put(table, text(connection, "SELECT relfilenode FROM pg_class WHERE oid = 'public." + table + "'::regclass"));
         }

         //////////////////////////////////////////////////////////////////////////////
         // this release cannot run before its columns exist: it refuses, and writes //
         // nothing                                                                  //
         //////////////////////////////////////////////////////////////////////////////
         assertThatThrownBy(() -> RdbmsTestSupport.instance(POSTGRES.getJdbcUrl(), "app", "fixture", config, true)).as("a host starting this release before the migration")
            .hasMessageContaining("Cannot read WORM Audit Settings");
         use(current);
         assertThatThrownBy(() -> new WormAuditChainer(config).chainOnce()).isInstanceOf(Exception.class);
         assertThatThrownBy(() -> new WormAuditVerifier(config).verify()).isInstanceOf(Exception.class);
         assertThat(evidence(connection)).isEqualTo(evidenceBefore);

         /////////////////////////////////////////////////////////////////////////////////
         // the migration, as the owner, with the guards in place and rows in the tables //
         /////////////////////////////////////////////////////////////////////////////////
         String startedAt = text(connection, "SELECT now()");
         sql(connection, script);
         for(String table : WRITE_ONCE)
         {
            assertThat(text(connection, "SELECT relfilenode FROM pg_class WHERE oid = 'public." + table + "'::regclass")).as(table + " is not rewritten").isEqualTo(filesBefore.get(table));
            assertThat(count(connection, "SELECT count(*) FROM pg_attribute WHERE attrelid = 'public." + table + "'::regclass AND attname IN ('create_date', 'modify_date')"
               + " AND atthasmissing AND attnotnull")).as(table + " keeps the value for existing rows in the catalog").isEqualTo(2);
            assertThat(count(connection, "SELECT count(*) FROM " + table + " WHERE create_date IS DISTINCT FROM modify_date OR create_date < '" + startedAt + "'::timestamptz"))
               .as(table + ": existing rows show the time of the migration in both columns").isZero();
            assertThat(count(connection, "SELECT count(DISTINCT create_date) FROM " + table)).as(table + ": one value for every existing row").isLessThanOrEqualTo(1);
         }
         assertThat(count(connection, "SELECT count(*) FROM worm_audit_chain")).isEqualTo(3);
         assertThat(count(connection, "SELECT count(*) FROM worm_audit_settings WHERE create_date = modify_date")).as("the settings row takes the nearest time it has").isEqualTo(1);
         assertThat(evidence(connection)).as("every column that existed is unchanged").isEqualTo(evidenceBefore);

         Map<String, String> datesAfter = rowDates(connection);
         sql(connection, script);
         assertThat(rowDates(connection)).as("applying the script again moves nothing").isEqualTo(datesAfter);

         ////////////////////////////////////////////////////
         // this release, on rows the previous one wrote   //
         ////////////////////////////////////////////////////
         assertThat(new WormAuditVerifier(config).verify().getBreaks()).as("the chain written before the migration verifies").isEmpty();
         Map<String, byte[]> builtAfter = build(config, SEALED.plusSeconds(86400));
         for(String name : ExportFiles.NAMES)
         {
            assertThat(builtAfter.get(name)).as(name + " of the same range is the same bytes after the migration").isEqualTo(builtBefore.get(name));
         }

         /////////////////////////////////////////////////////////////////////////////
         // a rolling deployment: the previous release appends to the new schema,   //
         // then this release does                                                  //
         /////////////////////////////////////////////////////////////////////////////
         use(previous);
         audit(4);
         assertThat(new WormAuditChainer(config).chainOnce().links()).isEqualTo(1);
         assertThat(count(connection, "SELECT count(*) FROM worm_audit_chain WHERE id = 4 AND create_date = modify_date AND create_date >= '" + startedAt + "'::timestamptz"))
            .as("a previous-release insert takes both dates from the column default").isEqualTo(1);
         use(current);
         audit(5);
         detail(3, 5);
         assertThat(new WormAuditChainer(config).chainOnce().links()).isEqualTo(1);
         assertThat(new WormAuditVerifier(config).verify().getBreaks()).as("a chain that spans the migration verifies").isEmpty();
         assertThat(count(connection, "SELECT count(*) FROM worm_audit_checkpoint")).as("one signed checkpoint per link").isEqualTo(5);

         QRecord sealedAfter = new SealedExporter(config, storage).run("USER", SEALED.plusSeconds(86400)).row();
         assertThat(sealedAfter.getValueLong("from_link_id")).isEqualTo(3);
         assertThat(sealedAfter.getValueLong("to_link_id")).isEqualTo(5);
         assertThat(sealedAfter.getValueString("prev_manifest_sha256")).isEqualTo(sealedBefore.getValueString("manifest_sha256"));
         for(QRecord export : List.of(sealedBefore, sealedAfter))
         {
            assertThat(inspect(storage, STORE.get(WormAuditTables.EXPORT, export.getValueLong("id")))).as("export " + export.getValueLong("id") + " verifies against the live rows").isEmpty();
         }
      }
   }



   /*******************************************************************************
    ** The settings row edited as a client edits it: with the modify date it read
    ** as the expected version, and without one. Both are accepted whatever the
    ** JVM's zone, createDate is kept and modifyDate moves. The table opts out of
    ** record versions: core binds an expected version as a UTC wall clock, which
    ** a timestamptz column reads in the session zone, so outside UTC a versioned
    ** edit of this row was always a conflict.
    *******************************************************************************/
   @ParameterizedTest
   @ValueSource(strings = { "UTC", "America/Chicago" })
   void aSettingsEditIsAcceptedWithOrWithoutItsVersionInAnyZone(String zone) throws Exception
   {
      TimeZone original = TimeZone.getDefault();
      try(var connection = owner())
      {
         sql(connection, script);
         TimeZone.setDefault(TimeZone.getTimeZone(zone));
         use(current);
         WormAuditSettingsTest.editor();
         assertThat(current.getTable(WormAuditTables.SETTINGS).getRecordVersionField()).as("the settings table opts out of record versions").isEmpty();
         String created = text(connection, "SELECT create_date FROM worm_audit_settings");
         for(String notes : List.of("with the version read from the seeded row", "with the version core wrote", "without a version"))
         {
            String modified = text(connection, "SELECT modify_date FROM worm_audit_settings");
            QRecord read = new QueryAction().execute(new QueryInput(WormAuditTables.SETTINGS).withFilter(new QQueryFilter())).getRecords().getFirst();
            UpdateInput input = new UpdateInput(WormAuditTables.SETTINGS).withRecord(new QRecord().withValue("id", "1").withValue("notes", notes)).withInputSource(QInputSource.USER);
            if(!notes.startsWith("without"))
            {
               input.withExpectedVersions(Map.<Serializable, Serializable>of("1", read.getValueInstant(WormAuditTables.MODIFY_DATE).toString()));
            }
            assertThat(new UpdateAction().execute(input).getRecords().getFirst().getErrors()).as(zone + ": an edit " + notes + " is accepted").isEmpty();
            assertThat(text(connection, "SELECT notes FROM worm_audit_settings")).isEqualTo(notes);
            assertThat(text(connection, "SELECT create_date FROM worm_audit_settings")).as(zone + ": create_date is kept").isEqualTo(created);
            assertThat(count(connection, "SELECT count(*) FROM worm_audit_settings WHERE modify_date > '" + modified + "'::timestamptz")).as(zone + ": modify_date moves").isEqualTo(1);
         }
      }
      finally
      {
         TimeZone.setDefault(original);
      }
   }



   /*******************************************************************************
    ** Every writer sets both dates in the statement it already runs: equal, the
    ** real instant in a non-UTC session, and never moved. Retention and the purge
    ** keep reading the audit timestamp, and verification does not read the dates.
    *******************************************************************************/
   @Test
   void everyWriterSetsBothDatesAndNothingReadsThem() throws Exception
   {
      TimeZone original = TimeZone.getDefault();
      try(var connection = owner())
      {
         sql(connection, script);
         use(current);
         lookups();
         audit(1);
         detail(1, 1);
         audit(2);
         detail(2, 2);
         sql(connection, "INSERT INTO audit(id,audit_table_id,audit_user_id,record_id,message,timestamp) VALUES(3,1,1,17,'Record was Edited',now()-interval '2 minutes')");

         //////////////////////////////////////////////////////////////////////////
         // the application's inserts, from a JVM and session that are not UTC:  //
         // links, checkpoints, an export and a verification record. The coverage //
         // rows come from the chain trigger.                                    //
         //////////////////////////////////////////////////////////////////////////
         TimeZone.setDefault(TimeZone.getTimeZone("America/Chicago"));
         assertThat(new WormAuditChainer(config).chainOnce().links()).isEqualTo(3);
         QRecord sealed = new SealedExporter(config, new SealedExportTest.MemorySealedStore()).run("USER", SEALED).row();
         assertThat(sealed).isNotNull();
         assertThat(new WormAuditVerifier(config).verify().getBreaks()).isEmpty();
         verificationRecord(sealed.getValueLong("id"));
         TimeZone.setDefault(original);

         for(String table : List.of(WormAuditTables.CHAIN, WormAuditTables.CHAIN_DETAIL, WormAuditTables.CHECKPOINT, WormAuditTables.EXPORT, WormAuditTables.VERIFICATION))
         {
            assertThat(count(connection, "SELECT count(*) FROM " + table)).as(table + " has rows").isPositive();
            assertThat(count(connection, "SELECT count(*) FROM " + table + " WHERE create_date IS DISTINCT FROM modify_date")).as(table + ": modify_date equals create_date").isZero();
            assertThat(count(connection, "SELECT count(*) FROM " + table + " WHERE abs(extract(epoch FROM (create_date - now()))) > 300"))
               .as(table + ": the row time is the real instant").isZero();
            assertThatThrownBy(() -> sql(connection, "UPDATE " + table + " SET modify_date = now()")).as(table + ": the dates never move, even for the owner")
               .isInstanceOf(SQLException.class).hasMessageContaining("worm_audit:");
         }

         //////////////////////////////////////////////////////////////////////////////
         // nothing reads the dates. A link given a ten-year-old row time (guard off) //
         // still verifies, and the purge keeps it: only the audit timestamp decides. //
         // The purge function's own inserts (a refusal, then a purge) get both dates. //
         //////////////////////////////////////////////////////////////////////////////
         sql(connection, "ALTER TABLE worm_audit_chain DISABLE TRIGGER worm_audit_row_guard; UPDATE worm_audit_chain SET create_date = now() - interval '10 years',"
            + " modify_date = now() - interval '10 years' WHERE id = 3; ALTER TABLE worm_audit_chain ENABLE TRIGGER worm_audit_row_guard");
         assertThat(count(connection, "SELECT count(*) FROM worm_audit_chain WHERE id < 3 AND create_date > now() - interval '1 hour'")).as("links 1 and 2 were written seconds ago").isEqualTo(2);
         assertThat(new WormAuditVerifier(config).verify().getBreaks()).as("the row dates are outside everything verification reads").isEmpty();
         sql(connection, "SELECT worm_audit_purge(now())");
         sql(connection, "SELECT worm_audit_purge(now() - interval '6 years')");
         assertThat(text(connection, "SELECT string_agg(outcome || ':' || coalesce(links_deleted, 0), ',' ORDER BY id) FROM worm_audit_purge")).isEqualTo("REFUSED:0,PURGED:2");
         assertThat(text(connection, "SELECT string_agg(id::text, ',') FROM worm_audit_chain")).as("the link with a ten-year-old row time and a recent audit stays").isEqualTo("3");
         assertThat(count(connection, "SELECT count(*) FROM worm_audit_purge WHERE create_date IS DISTINCT FROM modify_date OR abs(extract(epoch FROM (create_date - now()))) > 300"))
            .as("the purge function's rows have both dates").isZero();
         assertThatThrownBy(() -> sql(connection, "UPDATE worm_audit_purge SET modify_date = now()")).isInstanceOf(SQLException.class).hasMessageContaining("worm_audit:");
         assertThat(new WormAuditVerifier(config).verify().getBreaks()).isEmpty();

         assertThat(count(connection, "SELECT count(*) FROM worm_audit_settings WHERE create_date <= modify_date")).as("the seeded settings row has both dates").isEqualTo(1);
      }
      finally
      {
         TimeZone.setDefault(original);
      }
   }
}
