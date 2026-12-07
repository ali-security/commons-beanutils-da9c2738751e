/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.commons.beanutils.bugs;

import junit.framework.TestCase;

import org.apache.commons.beanutils.BeanUtilsBean;
import org.apache.commons.beanutils.PropertyUtilsBean;
import org.apache.commons.beanutils.SuppressPropertiesBeanIntrospector;
import org.apache.commons.beanutils.TestEnum;

/**
 * Fix CVE: https://nvd.nist.gov/vuln/detail/CVE-2025-48734.
 * <p>
 * Access to the {@code declaringClass} property of an {@code enum} exposes
 * the enum's {@code ClassLoader}. It is therefore suppressed by default.
 */
public class EnumDeclaringClassTestCase extends TestCase {

    public static class Fixture {

        String name = "default";
        TestEnum testEnum = TestEnum.A;

        public String getName() {
            return name;
        }

        public TestEnum getTestEnum() {
            return testEnum;
        }

        public void setName(final String name) {
            this.name = name;
        }

        public void setTestEnum(final TestEnum day) {
            this.testEnum = day;
        }
    }

    /**
     * Allow opt-out to make your app less secure but allow access to "declaringClass".
     */
    public void testAllowAccessToClassPropertyFromBeanUtilsBean() throws Exception {
        final BeanUtilsBean bub = new BeanUtilsBean();
        final PropertyUtilsBean propertyUtilsBean = bub.getPropertyUtils();
        propertyUtilsBean.removeBeanIntrospector(SuppressPropertiesBeanIntrospector.SUPPRESS_DECLARING_CLASS);
        final Fixture fixture = new Fixture();
        final String string = bub.getProperty(fixture, "testEnum.declaringClass");
        assertEquals("class " + TestEnum.class.getName(), string);
        final Object teClass = propertyUtilsBean.getNestedProperty(fixture, "testEnum.declaringClass");
        assertTrue("Expected Class instance", teClass instanceof Class);
        assertTrue("Expected TestEnum class", TestEnum.class.equals(teClass));
        final ClassLoader classLoader = ((Class<?>) teClass).getClassLoader();
        assertNotNull(classLoader);
        assertNotNull(bub.getProperty(fixture, "testEnum.declaringClass.classLoader"));
        final Object loader = propertyUtilsBean.getNestedProperty(fixture, "testEnum.declaringClass.classLoader");
        assertTrue("Expected ClassLoader instance", loader instanceof ClassLoader);
    }

    /**
     * Allow opt-out to make your app less secure but allow access to "declaringClass".
     */
    public void testAllowAccessToClassPropertyFromPropertyUtilsBean() throws Exception {
        final PropertyUtilsBean propertyUtilsBean = new PropertyUtilsBean();
        propertyUtilsBean.removeBeanIntrospector(SuppressPropertiesBeanIntrospector.SUPPRESS_DECLARING_CLASS);
        final Fixture fixture = new Fixture();
        final Object cls = propertyUtilsBean.getNestedProperty(fixture, "testEnum.declaringClass");
        assertTrue("Expected Class instance", cls instanceof Class);
        assertTrue("Expected TestEnum class", TestEnum.class.equals(cls));
        final ClassLoader classLoader = ((Class<?>) cls).getClassLoader();
        assertNotNull(classLoader);
        final Object loader = propertyUtilsBean.getNestedProperty(fixture, "testEnum.declaringClass.classLoader");
        assertTrue("Expected ClassLoader instance", loader instanceof ClassLoader);
    }

    /**
     * By default opt-in to security that does not allow access to "declaringClass".
     */
    public void testSuppressClassPropertyByDefaultFromBeanUtilsBean() throws Exception {
        final Fixture fixture = new Fixture();
        final BeanUtilsBean bub = new BeanUtilsBean();
        try {
            bub.getProperty(fixture, "testEnum.declaringClass.classLoader");
            fail("Expected NoSuchMethodException");
        } catch (final NoSuchMethodException e) {
            // expected
        }
    }

    /**
     * By default opt-in to security that does not allow access to "declaringClass".
     */
    public void testSuppressClassPropertyByDefaultFromPropertyUtilsBean() throws Exception {
        final Fixture fixture = new Fixture();
        final PropertyUtilsBean propertyUtilsBean = new PropertyUtilsBean();
        try {
            propertyUtilsBean.getNestedProperty(fixture, "testEnum.declaringClass.classLoader");
            fail("Expected NoSuchMethodException");
        } catch (final NoSuchMethodException e) {
            // expected
        }
    }
}
