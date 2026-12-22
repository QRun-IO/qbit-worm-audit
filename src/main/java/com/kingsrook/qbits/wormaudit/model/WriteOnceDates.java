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

package com.kingsrook.qbits.wormaudit.model;


import java.io.Serializable;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import com.kingsrook.qqq.backend.core.actions.customizers.TableCustomizerInterface;
import com.kingsrook.qqq.backend.core.context.QContext;
import com.kingsrook.qqq.backend.core.exceptions.QException;
import com.kingsrook.qqq.backend.core.model.actions.tables.insert.InsertInput;
import com.kingsrook.qqq.backend.core.model.data.QRecord;
import com.kingsrook.qqq.backend.module.rdbms.model.metadata.RDBMSBackendMetaData;


/*******************************************************************************
 ** One row time for a write-once row. Core stamps createDate and modifyDate
 ** with two clock readings; this runs after it, in the insert the writer already
 ** makes, and gives modifyDate the createDate value, so the two are equal and,
 ** with no update path, stay equal. No statement, lock or transaction is added.
 ** RDBMS backends get a Timestamp, which keeps the instant in a non-UTC session
 ** (the same reason AuditStore converts the recorded times).
 *******************************************************************************/
public class WriteOnceDates implements TableCustomizerInterface
{
   /*******************************************************************************
    ** Runs after core's field behaviors (the default pre-insert position).
    *******************************************************************************/
   @Override
   public List<QRecord> preInsert(InsertInput input, List<QRecord> records, boolean preview) throws QException
   {
      boolean rdbms = QContext.getQInstance().getBackendForTable(input.getTableName()) instanceof RDBMSBackendMetaData;
      for(QRecord row : records)
      {
         Instant written = row.getValueInstant(WormAuditTables.CREATE_DATE);
         if(written != null)
         {
            Serializable value = rdbms ? Timestamp.from(written) : written;
            row.setValue(WormAuditTables.CREATE_DATE, value);
            row.setValue(WormAuditTables.MODIFY_DATE, value);
         }
      }
      return (records);
   }
}
