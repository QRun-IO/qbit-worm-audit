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


import java.util.LinkedHashMap;
import java.util.Map;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.kingsrook.qbits.wormaudit.WormAuditQBitConfig;
import com.kingsrook.qqq.backend.core.exceptions.QException;
import com.kingsrook.qqq.backend.core.model.metadata.QInstance;
import com.kingsrook.qqq.backend.core.model.metadata.help.QHelpContent;
import com.kingsrook.qqq.backend.core.model.metadata.help.bundles.HelpBundle;
import com.kingsrook.qqq.backend.core.model.metadata.help.bundles.HelpBundleEntry;
import com.kingsrook.qqq.backend.core.model.metadata.help.bundles.HelpBundleLayer;
import com.kingsrook.qqq.backend.core.model.metadata.help.bundles.HelpBundles;
import com.kingsrook.qqq.backend.core.model.metadata.layout.QAppMetaData;
import com.kingsrook.qqq.backend.core.model.metadata.tables.QTableMetaData;


/*******************************************************************************
 ** Applies help/qbit-worm-audit.yaml (the QQQ help-bundle format) to the WORM
 ** Audit app and its worm_audit_* tables: what each table is for and how its
 ** rows get created, shown on the table screen and when it is empty.
 ** The bundle's app entry is keyed to the default app name; a host that renames
 ** the app gets the same text.
 ** Core registers and validates the bundle. Inline help remains available to
 ** hosts without a persistent help table.
 *******************************************************************************/
public final class WormAuditHelp
{
   public static final String RESOURCE = "/help/qbit-worm-audit.yaml";
   public static final String SLOT     = "help";



   /*******************************************************************************
    ** Utility class.
    *******************************************************************************/
   private WormAuditHelp()
   {
   }



   /*******************************************************************************
    ** The bundle's entries by key, validated (fails startup if malformed).
    *******************************************************************************/
   public static Map<String, JsonNode> entries() throws QException
   {
      HelpBundle bundle = HelpBundles.load(RESOURCE.substring(1), WormAuditHelp.class.getClassLoader());
      validate(bundle);
      ObjectMapper mapper = new ObjectMapper();
      Map<String, JsonNode> result = new LinkedHashMap<>();
      for(HelpBundleEntry entry : bundle.getEntries())
      {
         result.put(entry.getKey(), mapper.valueToTree(entry));
      }
      return (result);
   }



   /*******************************************************************************
    ** Keep the tighter summary and content requirements of the audit screens.
    *******************************************************************************/
   private static void validate(HelpBundle bundle) throws QException
   {
      if(!"qbit-worm-audit".equals(bundle.getId()) || bundle.getLayer() != HelpBundleLayer.QBIT)
      {
         throw (new QException("Invalid WORM Audit help bundle"));
      }
      var keys = new java.util.HashSet<String>();
      for(HelpBundleEntry entry : bundle.getEntries())
      {
         if(entry.getSummary() == null || entry.getSummary().isBlank() || entry.getSummary().length() > 120
            || entry.getContent() == null || entry.getContent().isBlank() || !keys.add(entry.getKey()))
         {
            throw (new QException("Invalid or duplicate WORM Audit help entry " + entry.getKey()));
         }
      }
   }



   /*******************************************************************************
    ** Apply the help to the app and every worm_audit_* table. A host's own help on
    ** a table or the app is kept (the bundle only fills the slot).
    *******************************************************************************/
   public static void apply(QInstance qInstance, WormAuditQBitConfig config) throws QException
   {
      HelpBundles registry = HelpBundles.of(qInstance);
      HelpBundle bundle = registry.getBundles().stream().filter(b -> "qbit-worm-audit".equals(b.getId())).findFirst().orElse(null);
      if(bundle == null)
      {
         HelpBundles.register(qInstance, RESOURCE.substring(1), WormAuditHelp.class.getClassLoader());
         bundle = registry.getBundles().getLast();
         validate(bundle);
         // Register only the app that the host installed, including a custom app name.
         bundle.setEntries(bundle.getEntries().stream().filter(entry -> config.getIncludeApp() || !entry.getKey().startsWith("app:")).toList());
         for(HelpBundleEntry entry : bundle.getEntries())
         {
            if(entry.getKey().startsWith("app:"))
            {
               entry.setKey("app:" + config.getAppName() + ";slot:" + SLOT);
               HelpBundles.validateEntry(entry);
            }
         }
      }
      for(HelpBundleEntry entry : bundle.getEntries())
      {
         String key = entry.getKey();
         if(key.startsWith("table:"))
         {
            QTableMetaData table = qInstance.getTable(key.substring("table:".length(), key.indexOf(';')));
            if(table != null && (table.getHelpContent() == null || !table.getHelpContent().containsKey(SLOT)))
            {
               table.withHelpContent(SLOT, content(entry));
            }
         }
         else if(config.getIncludeApp() && key.startsWith("app:"))
         {
            QAppMetaData app = qInstance.getApp(config.getAppName());
            if(app != null && (app.getHelpContent() == null || !app.getHelpContent().containsKey(SLOT)))
            {
               app.withHelpContent(SLOT, content(entry));
            }
         }
      }
   }



   /*******************************************************************************
    ** Summary as the first paragraph, then the content, as markdown.
    *******************************************************************************/
   static QHelpContent content(HelpBundleEntry entry)
   {
      return (new QHelpContent().withContentAsMarkdown(entry.getSummary().strip() + "\n\n" + entry.getContent().strip()));
   }

}
