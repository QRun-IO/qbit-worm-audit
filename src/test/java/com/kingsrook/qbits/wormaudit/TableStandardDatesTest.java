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


import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import com.kingsrook.qbits.wormaudit.chain.WormAuditChainer;
import com.kingsrook.qbits.wormaudit.ddl.WormAuditDdl;
import com.kingsrook.qbits.wormaudit.export.ExportFiles;
import com.kingsrook.qbits.wormaudit.export.SealedExportVerifier;
import com.kingsrook.qbits.wormaudit.export.SealedExporter;
import com.kingsrook.qbits.wormaudit.model.WormAuditTables;
import com.kingsrook.qbits.wormaudit.model.WriteOnceDates;
import com.kingsrook.qbits.wormaudit.processes.VerificationRuns;
import com.kingsrook.qbits.wormaudit.verify.WormAuditVerifier;
import com.kingsrook.qqq.backend.core.actions.customizers.TableCustomizers;
import com.kingsrook.qqq.backend.core.actions.tables.UpdateAction;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.model.actions.tables.insert.InsertInput;
import com.kingsrook.qqq.backend.core.model.actions.tables.update.UpdateInput;
import com.kingsrook.qqq.backend.core.model.data.QRecord;
import com.kingsrook.qqq.backend.core.model.metadata.QBackendMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.fields.DynamicDefaultValueBehavior;
import com.kingsrook.qqq.backend.core.model.metadata.fields.QFieldMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.fields.QFieldType;
import com.kingsrook.qqq.backend.core.model.metadata.tables.QTableMetaData;
import com.kingsrook.qqq.backend.core.model.session.QSession;
import com.kingsrook.qqq.backend.core.modules.backend.implementations.memory.MemoryBackendModule;
import com.kingsrook.qqq.backend.module.rdbms.model.metadata.RDBMSTableBackendDetails;
import org.junit.jupiter.api.Test;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.STORE;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.audit;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.detail;
import static com.kingsrook.qbits.wormaudit.WormAuditTestSupport.init;
import static org.assertj.core.api.Assertions.assertThat;


/*******************************************************************************
 ** The QQQ table standard for every table this qbit declares: createDate and
 ** modifyDate, both DATE_TIME, read-only, with the core date behaviors. The
 ** tables are found from the produced instance, never listed here, so a table
 ** added later without the two dates fails.
 **
 ** On a write-once table the two are one row time: set in the insert that writes
 ** the row, equal, and apart from the recorded time that is evidence. Nothing
 ** hashed, signed, checkpointed, exported or verified reads them: rows written
 ** by the previous release (no dates) verify, and an export of them is the same
 ** bytes. TableStandardDatesPostgresTest shows the same through the shipped
 ** migration on PostgreSQL.
 *******************************************************************************/
class TableStandardDatesTest
{
   static final Instant RECORDED = Instant.parse("2021-06-01T00:00:00Z");
   static final Instant SEALED = Instant.parse("2021-06-02T02:00:00Z");



   /*******************************************************************************
    ** Records what the exporter built and refuses the last upload, so the run
    ** leaves no export row: the same range can be built again and compared.
    *******************************************************************************/
   static class Capture extends SealedExportTest.MemorySealedStore
   {
      final Map<String, byte[]> files = new LinkedHashMap<>();



      /*******************************************************************************
       ** Keep each file's bytes; the manifest gets no version, which refuses the run.
       *******************************************************************************/
      @Override
      public String put(String key, Path file, com.kingsrook.qbits.objectstorage.api.LockMode mode, Instant until) throws Exception
      {
         String name = key.substring(key.lastIndexOf('/') + 1);
         files.put(name, Files.readAllBytes(file));
         return ("manifest.json".equals(name) ? null : super.put(key, file, mode, until));
      }
   }



   /*******************************************************************************
    ** The tables the producer declared, read from the instance it produced.
    *******************************************************************************/
   static List<QTableMetaData> declared(QInstance instance)
   {
      String qBit = instance.getQBits().values().stream().filter(q -> q.getConfig() instanceof WormAuditQBitConfig).findFirst().orElseThrow().getName();
      List<QTableMetaData> tables = instance.getTables().values().stream().filter(table -> qBit.equals(table.getSourceQBitName())).toList();
      assertThat(tables).as("tables declared by the producer").isNotEmpty();
      return (tables);
   }



   /*******************************************************************************
    ** The metadata of the previous release: the same tables without the two row
    ** dates (the settings table already had its modify date) and without the
    ** customizer that equalizes them. Its statements are that release's statements.
    *******************************************************************************/
   static QInstance previousRelease(QInstance instance)
   {
      for(QTableMetaData table : declared(instance))
      {
         List<String> removed = WormAuditTables.SETTINGS.equals(table.getName()) ? List.of(WormAuditTables.CREATE_DATE) : List.of(WormAuditTables.CREATE_DATE, WormAuditTables.MODIFY_DATE);
         removed.forEach(table.getFields()::remove);
         table.getSections().stream().filter(section -> section.getFieldNames() != null)
            .forEach(section -> section.setFieldNames(section.getFieldNames().stream().filter(field -> !removed.contains(field)).toList()));
         if(!WormAuditTables.SETTINGS.equals(table.getName()))
         {
            table.getCustomizers().remove(TableCustomizers.PRE_INSERT_RECORD.getRole());
         }
      }
      return (instance);
   }



   /*******************************************************************************
    ** Build the pending export range without leaving an export row.
    *******************************************************************************/
   static Map<String, byte[]> build(WormAuditQBitConfig config, Instant now)
   {
      Capture capture = new Capture();
      var result = new SealedExporter(config, capture).run("USER", now);
      assertThat(result.failed()).as("the capture refuses the manifest upload").isTrue();
      assertThat(result.message()).contains("manifest.json returned no version id");
      assertThat(capture.files.keySet()).containsExactlyElementsOf(ExportFiles.NAMES);
      return (capture.files);
   }



   /*******************************************************************************
    ** Every declared table has the two standard dates.
    *******************************************************************************/
   @Test
   void everyDeclaredTableHasCreateDateAndModifyDate() throws Exception
   {
      QInstance instance = init(new WormAuditQBitConfig());
      Map<String, DynamicDefaultValueBehavior> standard = Map.of(WormAuditTables.CREATE_DATE, DynamicDefaultValueBehavior.CREATE_DATE,
         WormAuditTables.MODIFY_DATE, DynamicDefaultValueBehavior.MODIFY_DATE);
      assertThat(WormAuditTables.CREATE_DATE).isEqualTo("createDate");
      assertThat(WormAuditTables.MODIFY_DATE).isEqualTo("modifyDate");
      for(QTableMetaData table : declared(instance))
      {
         for(var entry : standard.entrySet())
         {
            String name = table.getName() + "." + entry.getKey();
            assertThat(table.getFields()).as(name).containsKey(entry.getKey());
            QFieldMetaData field = table.getField(entry.getKey());
            assertThat(field.getType()).as(name + " type").isEqualTo(QFieldType.DATE_TIME);
            assertThat(field.getIsEditable()).as(name + " is not editable").isFalse();
            assertThat(field.getBehaviorOnlyIfSet(DynamicDefaultValueBehavior.class)).as(name + " behavior").isEqualTo(entry.getValue());
            assertThat(field.getBackendName()).as(name + " column").isEqualTo(RdbmsTestSupport.snake(entry.getKey()));
            assertThat(table.getSections().stream().filter(section -> section.getFieldNames() != null)
               .flatMap(section -> section.getFieldNames().stream()).toList()).as(name + " is shown on the record").contains(entry.getKey());
         }
         if(!WormAuditTables.SETTINGS.equals(table.getName()))
         {
            assertThat(table.getCustomizers().get(TableCustomizers.PRE_INSERT_RECORD.getRole()).getName()).as(table.getName() + " is write-once: one row time")
               .isEqualTo(WriteOnceDates.class.getName());
            assertThat(table.getField(WormAuditTables.CREATE_DATE).getHelpContents().getFirst().getContent()).as(table.getName() + " says the row time is not the evidence")
               .contains("Not part of the chain, a signature or an export");
         }
      }
      assertThat(declared(instance)).extracting(QTableMetaData::getName).containsExactlyInAnyOrderElementsOf(WormAuditTables.ALL);
   }



   /*******************************************************************************
    ** The shipped migration gives every declared table both columns, and updates
    ** no write-once table to do it.
    *******************************************************************************/
   @Test
   void theShippedSchemaHasBothColumnsOnEveryDeclaredTable() throws Exception
   {
      QInstance instance = init(new WormAuditQBitConfig());
      String ddl = WormAuditDdl.postgres(new WormAuditQBitConfig());
      for(QTableMetaData table : declared(instance))
      {
         String physical = ((RDBMSTableBackendDetails) table.getBackendDetails()).getTableName();
         for(String field : List.of(WormAuditTables.CREATE_DATE, WormAuditTables.MODIFY_DATE))
         {
            String column = table.getField(field).getBackendName();
            assertThat(Pattern.compile("(CREATE TABLE IF NOT EXISTS|ALTER TABLE) public\\." + physical + "\\s[^;]*\\s" + column + " timestamptz NOT NULL DEFAULT now\\(\\)").matcher(ddl).find())
               .as("the script creates or adds " + physical + "." + column + " with the current time as its default").isTrue();
         }
      }
      String migration = ddl.substring(ddl.indexOf("-- changeset worm-audit:14"));
      assertThat(migration).as("existing rows are filled by the column default, never by a row update").doesNotContain("DISABLE TRIGGER", "DELETE", "TRUNCATE", "DROP");
      assertThat(migration.lines().filter(line -> line.startsWith("UPDATE "))).as("only the editable settings row is updated")
         .containsExactly("UPDATE public.worm_audit_settings SET create_date = modify_date WHERE create_date > modify_date;");
      assertThat(migration).as("no function or trigger is replaced").doesNotContain("FUNCTION", "TRIGGER", "pg_advisory");
   }



   /*******************************************************************************
    ** Each writer sets both dates in its own insert: equal, the time the row was
    ** written, and not the recorded time (which the test's clock supplies).
    *******************************************************************************/
   @Test
   void writeOnceRowsGetOneRowTimeApartFromTheRecordedTime() throws Exception
   {
      var config = ChainVerificationTest.signed();
      init(config);
      audit(1);
      detail(1, 1);
      Instant before = Instant.now().truncatedTo(ChronoUnit.MICROS); // stored dates are microsecond-precision
      assertThat(new WormAuditChainer(config).chainOnce(RECORDED).links()).isEqualTo(1);
      var export = new SealedExporter(config, new SealedExportTest.MemorySealedStore()).run("USER", SEALED);
      assertThat(export.failed()).as(export.message()).isFalse();
      assertThat(VerificationRuns.run(null, "USER").passed()).isTrue();
      Instant after = Instant.now();
      for(String table : List.of(WormAuditTables.CHAIN, WormAuditTables.CHAIN_DETAIL, WormAuditTables.CHECKPOINT, WormAuditTables.EXPORT, WormAuditTables.VERIFICATION))
      {
         List<QRecord> rows = STORE.query(table, new com.kingsrook.qqq.backend.core.model.actions.tables.query.QQueryFilter());
         assertThat(rows).as(table).isNotEmpty();
         for(QRecord row : rows)
         {
            assertThat(row.getValueInstant(WormAuditTables.CREATE_DATE)).as(table + " createDate").isBetween(before, after);
            assertThat(row.getValueInstant(WormAuditTables.MODIFY_DATE)).as(table + " modifyDate equals createDate").isEqualTo(row.getValueInstant(WormAuditTables.CREATE_DATE));
         }
      }
      assertThat(STORE.get(WormAuditTables.CHAIN, 1).getValueInstant("chained_at")).as("the recorded time is kept as it was").isEqualTo(RECORDED);
      assertThat(STORE.get(WormAuditTables.CHECKPOINT, 1).getValueInstant("created_at")).isEqualTo(RECORDED);
      assertThat(STORE.get(WormAuditTables.EXPORT, 1).getValueInstant("sealed_at")).isEqualTo(SEALED);
      assertThat(STORE.get(WormAuditTables.CHAIN, 1).getValueInstant(WormAuditTables.CREATE_DATE)).as("the row time is not the recorded time").isAfter(SEALED);
   }



   /*******************************************************************************
    ** Core reads the clock once for each date. The write-once customizer gives the
    ** row one time, the create date, whatever the two readings were.
    *******************************************************************************/
   @Test
   void aWriteOnceRowTakesItsCreateDateAsItsModifyDate() throws Exception
   {
      init(new WormAuditQBitConfig());
      QRecord row = new QRecord().withValue(WormAuditTables.CREATE_DATE, RECORDED).withValue(WormAuditTables.MODIFY_DATE, RECORDED.plusNanos(1000));
      QRecord undated = new QRecord().withValue("id", 2L);
      new WriteOnceDates().preInsert(new InsertInput(WormAuditTables.CHAIN), List.of(row, undated), false);
      assertThat(row.getValue(WormAuditTables.CREATE_DATE)).isEqualTo(RECORDED);
      assertThat(row.getValue(WormAuditTables.MODIFY_DATE)).isEqualTo(RECORDED);
      assertThat(undated.getValues()).as("a row core gave no create date is left as it is").containsOnlyKeys("id");
   }



   /*******************************************************************************
    ** The settings row is the one editable row: an edit moves modifyDate and
    ** leaves createDate.
    *******************************************************************************/
   @Test
   void aSettingsEditMovesModifyDateAndLeavesCreateDate() throws Exception
   {
      var config = new WormAuditQBitConfig();
      init(config);
      WormAuditTestSupport.seedSettings(config);
      QRecord seeded = STORE.get(WormAuditTables.SETTINGS, 1);
      Instant created = seeded.getValueInstant(WormAuditTables.CREATE_DATE);
      Instant modified = seeded.getValueInstant(WormAuditTables.MODIFY_DATE);
      assertThat(created).as("an insert sets createDate").isNotNull();
      assertThat(modified).as("an insert sets modifyDate").isNotNull();
      Thread.sleep(20);
      WormAuditSettingsTest.editor();
      WormAuditSettingsTest.update("notes", "edited");
      QRecord edited = STORE.get(WormAuditTables.SETTINGS, 1);
      assertThat(edited.getValueString("notes")).isEqualTo("edited");
      assertThat(edited.getValueInstant(WormAuditTables.CREATE_DATE)).as("an update leaves createDate").isEqualTo(created);
      assertThat(edited.getValueInstant(WormAuditTables.MODIFY_DATE)).as("an update moves modifyDate").isAfter(modified);
      assertThat(STORE.where("auditDetail", "fieldName", "notes")).as("the edit is still audited").hasSize(1);

      //////////////////////////////////////////////////////////////////////////////
      // the modify date is not a record version here: an edit that carries one  //
      // is an ordinary edit (TableStandardDatesPostgresTest says why)           //
      //////////////////////////////////////////////////////////////////////////////
      assertThat(QContext.getQInstance().getTable(WormAuditTables.SETTINGS).getRecordVersionField()).as("the settings table opts out of record versions").isEmpty();
      var versioned = new UpdateInput(WormAuditTables.SETTINGS).withRecord(new QRecord().withValue("id", 1).withValue("notes", "edited again"));
      versioned.withExpectedVersions(Map.of(1, RECORDED.toString()));
      assertThat(new UpdateAction().execute(versioned).getRecords().getFirst().getErrors()).isEmpty();
      assertThat(STORE.get(WormAuditTables.SETTINGS, 1).getValueString("notes")).isEqualTo("edited again");
   }



   /*******************************************************************************
    ** Rows the previous release wrote carry no dates. They verify unchanged, a
    ** chain that continues after them verifies, and the export of a range is the
    ** same bytes whichever release builds it.
    *******************************************************************************/
   @Test
   void rowsWrittenBeforeTheDatesVerifyAndExportToTheSameBytes() throws Exception
   {
      var config = ChainVerificationTest.signed();
      QInstance current = init(config);
      QInstance previous = WormAuditTestSupport.core(new QBackendMetaData().withName("memory").withBackendType(MemoryBackendModule.class));
      new WormAuditQBitProducer().withQBitConfig(config).produce(previous);
      QContext.init(previousRelease(previous), new QSession());

      audit(1);
      detail(1, 1);
      audit(2);
      new WormAuditChainer(config).chainOnce(RECORDED);
      var storage = new SealedExportTest.MemorySealedStore();
      QRecord sealedBefore = new SealedExporter(config, storage).run("USER", SEALED).row();
      assertThat(sealedBefore).as("the previous release seals links 1 and 2").isNotNull();
      audit(3);
      detail(2, 3);
      new WormAuditChainer(config).chainOnce(RECORDED.plusSeconds(60));
      assertThat(new WormAuditVerifier(config).verify(null, RECORDED.plusSeconds(120)).getBreaks()).isEmpty();
      Map<String, byte[]> builtBefore = build(config, SEALED.plusSeconds(86400));
      List<String> linksBefore = STORE.all(WormAuditTables.CHAIN).stream().map(row -> row.getValueString("prev_hash") + row.getValueString("link_hash")).toList();
      assertThat(STORE.get(WormAuditTables.CHAIN, 1).getValue(WormAuditTables.CREATE_DATE)).as("previous-release rows have no dates").isNull();

      QContext.init(current, new QSession());
      assertThat(new WormAuditVerifier(config).verify(null, RECORDED.plusSeconds(120)).getBreaks()).as("the chain written before verifies unchanged").isEmpty();
      assertThat(STORE.all(WormAuditTables.CHAIN).stream().map(row -> row.getValueString("prev_hash") + row.getValueString("link_hash")).toList()).isEqualTo(linksBefore);
      Map<String, byte[]> builtAfter = build(config, SEALED.plusSeconds(86400));
      for(String name : ExportFiles.NAMES)
      {
         assertThat(builtAfter.get(name)).as(name + " of the same range is the same bytes").isEqualTo(builtBefore.get(name));
      }

      audit(4);
      detail(3, 4);
      assertThat(new WormAuditChainer(config).chainOnce(RECORDED.plusSeconds(180)).links()).isEqualTo(1);
      assertThat(STORE.get(WormAuditTables.CHAIN, 4).getValueInstant(WormAuditTables.CREATE_DATE)).isNotNull();
      assertThat(new WormAuditVerifier(config).verify(null, RECORDED.plusSeconds(240)).getBreaks()).as("a chain that spans both releases verifies").isEmpty();
      QRecord sealedAfter = new SealedExporter(config, storage).run("USER", SEALED.plusSeconds(86400)).row();
      assertThat(sealedAfter.getValueLong("from_link_id")).isEqualTo(3);
      assertThat(sealedAfter.getValueLong("to_link_id")).isEqualTo(4);
      for(QRecord export : List.of(sealedBefore, sealedAfter))
      {
         var report = new SealedExportVerifier(config, storage).verify(STORE.get(WormAuditTables.EXPORT, export.getValueLong("id")), "USER");
         assertThat(report.result().getBreaks()).as("export " + export.getValueLong("id") + " verifies against the live rows").isEmpty();
      }
   }
}
